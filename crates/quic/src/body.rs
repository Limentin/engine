use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h3::error::{Code, StreamError};
use h3::{client, server};
use http::HeaderMap;
use http_body::{Frame, SizeHint};
use http_body_util::combinators::UnsyncBoxBody;

use crate::transport::{Line, Receiver};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
/// The body of a request or an answer.
pub type Body = UnsyncBoxBody<Bytes, BoxError>;

/// Where a body comes from: the library has one type for each side.
pub trait Source {
  fn poll_data(&mut self, context: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamError>>;
  fn poll_trailers(
    &mut self,
    context: &mut Context<'_>,
  ) -> Poll<Result<Option<HeaderMap>, StreamError>>;
  fn stop(&mut self, code: Code);
}

macro_rules! source {
  ($side:ident) => {
    impl Source for $side::RequestStream<Receiver, Bytes> {
      fn poll_data(
        &mut self,
        context: &mut Context<'_>,
      ) -> Poll<Result<Option<Bytes>, StreamError>> {
        let piece = ready!(self.poll_recv_data(context))?;
        Poll::Ready(Ok(
          piece.map(|mut piece| piece.copy_to_bytes(piece.remaining())),
        ))
      }

      fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
      ) -> Poll<Result<Option<HeaderMap>, StreamError>> {
        self.poll_recv_trailers(context)
      }

      fn stop(&mut self, code: Code) {
        self.stop_sending(code);
      }
    }
  };
}

source!(server);
source!(client);

/// What the other end sends after the head of its request or answer.
pub struct Incoming<S> {
  stream: S,
  /// Only a client has to be kept short.
  line: Option<Arc<Line>>,
  /// Read before anybody asked for it.
  first: Option<Bytes>,
  /// Read early too.
  trailers: Option<HeaderMap>,
  /// What is still missing, if the other end said how much there is.
  missing: Option<u64>,
  state: State,
}

#[derive(Eq, PartialEq)]
enum State {
  Data,
  Trailers,
  Over,
}

impl<S: Source> Incoming<S> {
  pub fn new(stream: S, line: Option<Arc<Line>>, length: Option<u64>) -> Self {
    Self {
      stream,
      line,
      first: None,
      trailers: None,
      missing: length,
      state: State::Data,
    }
  }

  /// Looks whether there is anything at all. Over QUIC, the end of a request without a body can
  /// come later than its head, and backends want to know it before the first byte.
  pub fn poll_start(&mut self, context: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
    if self.first.is_none() && self.state == State::Data {
      self.first = ready!(self.poll_piece(context))?;
    }
    if self.first.is_none() && self.state == State::Trailers {
      self.trailers = ready!(self.stream.poll_trailers(context))?;
      self.state = State::Over;
    }
    Poll::Ready(Ok(()))
  }

  fn poll_piece(&mut self, context: &mut Context<'_>) -> Poll<Result<Option<Bytes>, BoxError>> {
    loop {
      let piece = match ready!(self.stream.poll_data(context)) {
        Err(error) => {
          self.state = State::Over;
          return Poll::Ready(Err(error.into()));
        }
        Ok(piece) => piece,
      };
      if let Some(line) = &self.line {
        line.refill();
      }
      let Some(piece) = piece else {
        self.state = State::Trailers;
        if self.missing.is_some_and(|missing| missing > 0) {
          return Poll::Ready(Err(self.wrong_length()));
        }
        return Poll::Ready(Ok(None));
      };
      if let Some(missing) = &mut self.missing {
        let length = u64::try_from(piece.len()).unwrap_or(u64::MAX);
        match missing.checked_sub(length) {
          Some(left) => *missing = left,
          None => return Poll::Ready(Err(self.wrong_length())),
        }
      }
      if !piece.is_empty() {
        return Poll::Ready(Ok(Some(piece)));
      }
    }
  }

  fn wrong_length(&mut self) -> BoxError {
    self.state = State::Over;
    self.stream.stop(Code::H3_MESSAGE_ERROR);
    "the body is not as long as its head said".into()
  }
}

impl<S: Source + Unpin> http_body::Body for Incoming<S> {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    context: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    if let Some(first) = self.first.take() {
      return Poll::Ready(Some(Ok(Frame::data(first))));
    }
    if self.state == State::Data {
      match ready!(self.poll_piece(context)) {
        Ok(Some(piece)) => return Poll::Ready(Some(Ok(Frame::data(piece)))),
        Ok(None) => {}
        Err(error) => return Poll::Ready(Some(Err(error))),
      }
    }
    if self.state == State::Trailers {
      let trailers = ready!(self.stream.poll_trailers(context));
      self.state = State::Over;
      return Poll::Ready(match trailers {
        Ok(Some(trailers)) => Some(Ok(Frame::trailers(trailers))),
        Ok(None) => None,
        Err(error) => Some(Err(error.into())),
      });
    }
    Poll::Ready(self.trailers.take().map(Frame::trailers).map(Ok))
  }

  fn is_end_stream(&self) -> bool {
    self.state == State::Over && self.first.is_none() && self.trailers.is_none()
  }

  fn size_hint(&self) -> SizeHint {
    let first = self.first.as_ref().map_or(0, Bytes::len);
    let first = u64::try_from(first).unwrap_or(u64::MAX);
    match self.missing {
      Some(missing) => SizeHint::with_exact(missing.saturating_add(first)),
      None if self.state == State::Data => SizeHint::default(),
      None => SizeHint::with_exact(first),
    }
  }
}
