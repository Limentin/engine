use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;

use crate::visit::{Change, Visit};
use crate::{Body, Failed};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Some frames, then the rest of a body.
struct Joined {
  frames: VecDeque<Frame<Bytes>>,
  rest: Option<Body>,
}

impl HttpBody for Joined {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    if let Some(frame) = self.frames.pop_front() {
      return Poll::Ready(Some(Ok(frame)));
    }
    match &mut self.rest {
      Some(rest) => Pin::new(rest).poll_frame(cx),
      None => Poll::Ready(None),
    }
  }

  fn is_end_stream(&self) -> bool {
    self.frames.is_empty() && self.rest.as_ref().is_none_or(HttpBody::is_end_stream)
  }

  fn size_hint(&self) -> SizeHint {
    let frames = self.frames.iter().filter_map(Frame::data_ref);
    let ready: u64 = frames.map(|data| data.len() as u64).sum();
    let rest = self.rest.as_ref();
    let rest = rest.map_or_else(|| SizeHint::with_exact(0), HttpBody::size_hint);
    let mut size = SizeHint::new();
    size.set_lower(ready.saturating_add(rest.lower()));
    if let Some(upper) = rest.upper() {
      size.set_upper(ready.saturating_add(upper));
    }
    size
  }
}

/// The whole of a body.
pub fn whole(bytes: Bytes, trailers: HeaderMap) -> Body {
  let mut frames = VecDeque::new();
  if !bytes.is_empty() {
    frames.push_back(Frame::data(bytes));
  }
  if !trailers.is_empty() {
    frames.push_back(Frame::trailers(trailers));
  }
  Joined { frames, rest: None }.boxed_unsync()
}

/// Reads all of a body. However this ends, the one that is left there is as good as before.
///
/// # Errors
/// When it has more than `most` bytes, or breaks off.
pub async fn read_whole(body: &mut Body, most: usize) -> Result<(Bytes, HeaderMap), String> {
  let mut read = BytesMut::new();
  let mut trailers = HeaderMap::new();
  loop {
    match body.frame().await {
      None => break,
      Some(Err(error)) => {
        let why = error.to_string();
        *body = and_then(read.freeze(), Broken(Some(error)).boxed_unsync());
        return Err(format!("the body broke off: {why}"));
      }
      Some(Ok(frame)) => match frame.into_data() {
        Ok(data) => read.extend_from_slice(&data),
        Err(frame) => trailers = frame.into_trailers().unwrap_or_default(),
      },
    }
    if read.len() > most {
      let rest = std::mem::replace(body, whole(Bytes::new(), HeaderMap::new()));
      *body = and_then(read.freeze(), rest);
      return Err(format!("the body has more than {most} bytes"));
    }
  }
  let read = read.freeze();
  *body = whole(read.clone(), trailers.clone());
  Ok((read, trailers))
}

fn and_then(first: Bytes, rest: Body) -> Body {
  Joined {
    frames: VecDeque::from([Frame::data(first)]),
    rest: Some(rest),
  }
  .boxed_unsync()
}

/// Nothing but an error.
struct Broken(Option<BoxError>);

impl HttpBody for Broken {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    _: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    Poll::Ready(self.0.take().map(Err))
  }
}

/// Which body of a request goes through a plugin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Way {
  Request,
  Answer,
}

type Working = Pin<Box<dyn Future<Output = (Source, VecDeque<Frame<Bytes>>)> + Send>>;

/// A body whose pieces a plugin changes, one after the other.
pub struct Changed {
  state: State,
  /// What the plugin made and nobody took yet.
  ready: VecDeque<Frame<Bytes>>,
  error: Option<BoxError>,
}

enum State {
  Waiting(Source),
  Working(Working),
  Over,
}

struct Source {
  body: Body,
  visit: Visit,
  way: Way,
  is_over: bool,
  error: Option<BoxError>,
}

impl Changed {
  pub fn new(body: Body, visit: Visit, way: Way) -> Self {
    Self {
      state: State::Waiting(Source {
        body,
        visit,
        way,
        is_over: false,
        error: None,
      }),
      ready: VecDeque::new(),
      error: None,
    }
  }
}

impl Source {
  async fn change(mut self, frame: Option<Frame<Bytes>>) -> (Self, VecDeque<Frame<Bytes>>) {
    let mut frames = VecDeque::new();
    if let Err(Failed(why)) = self.try_change(frame, &mut frames).await {
      self.is_over = true;
      self.error = Some(why.into());
    }
    (self, frames)
  }

  async fn try_change(
    &mut self,
    frame: Option<Frame<Bytes>>,
    frames: &mut VecDeque<Frame<Bytes>>,
  ) -> Result<(), Failed> {
    let trailers = match frame.map(Frame::into_data) {
      Some(Ok(piece)) => {
        match self.visit.piece(self.way, &piece).await? {
          Change::Keep => frames.push_back(Frame::data(piece)),
          Change::Replace(new) if new.is_empty() => {}
          Change::Replace(new) => frames.push_back(Frame::data(new.into())),
        }
        return Ok(());
      }
      Some(Err(frame)) => frame.into_trailers().unwrap_or_default(),
      None => HeaderMap::new(),
    };
    self.is_over = true;
    let (bytes, trailers) = self.visit.end(self.way, trailers).await?;
    if !bytes.is_empty() {
      frames.push_back(Frame::data(bytes));
    }
    if !trailers.is_empty() {
      frames.push_back(Frame::trailers(trailers));
    }
    Ok(())
  }
}

impl HttpBody for Changed {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    loop {
      if let Some(frame) = self.ready.pop_front() {
        return Poll::Ready(Some(Ok(frame)));
      }
      if let Some(error) = self.error.take() {
        return Poll::Ready(Some(Err(error)));
      }
      match &mut self.state {
        State::Over => return Poll::Ready(None),
        State::Working(working) => {
          let (mut source, frames) = ready!(working.as_mut().poll(cx));
          self.ready = frames;
          self.error = source.error.take();
          self.state = if source.is_over {
            State::Over
          } else {
            State::Waiting(source)
          };
        }
        State::Waiting(source) => {
          let frame = ready!(Pin::new(&mut source.body).poll_frame(cx)).transpose();
          let State::Waiting(source) = std::mem::replace(&mut self.state, State::Over) else {
            return Poll::Ready(None);
          };
          match frame {
            Ok(frame) => self.state = State::Working(Box::pin(source.change(frame))),
            Err(error) => return Poll::Ready(Some(Err(error))),
          }
        }
      }
    }
  }

  fn is_end_stream(&self) -> bool {
    self.ready.is_empty() && self.error.is_none() && matches!(self.state, State::Over)
  }
}
