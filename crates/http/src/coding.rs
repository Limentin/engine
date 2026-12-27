use std::error::Error;
use std::io::{self, BufReader, Read};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use flate2::bufread::MultiGzDecoder;
use http::header;
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use limentin_config::Coding;

use crate::Body;
use crate::fitting::Fields;
use crate::packer::{After, Packer};

type BoxError = Box<dyn Error + Send + Sync>;

/// Output is passed on in pieces of about this size.
const PIECE: usize = 16 * 1024;

/// The first of `offered` that the client likes best. `None` if it wants the plain text.
#[must_use]
pub fn choose_coding(headers: &(impl Fields + ?Sized), offered: &[Coding]) -> Option<Coding> {
  let mut wishes: Vec<(String, f32)> = Vec::new();
  headers.any(&header::ACCEPT_ENCODING, &mut |value| {
    let value = std::str::from_utf8(value).unwrap_or_default();
    wishes.extend(value.split(',').map(|wish| {
      let (name, more) = wish.split_once(';').unwrap_or((wish, ""));
      let weight = more
        .trim()
        .strip_prefix("q=")
        .map_or(Some(1.0), |q| q.parse().ok());
      (name.trim().to_ascii_lowercase(), weight.unwrap_or(0.0))
    }));
    false
  });
  let weight = |name: &str| {
    let named = wishes.iter().find(|(other, _)| other == name);
    let any = || wishes.iter().find(|(other, _)| other == "*");
    named.or_else(any).map(|(_, weight)| *weight)
  };
  let plain = wishes.iter().find(|(name, _)| name == "identity");
  let mut best: Option<(Coding, f32)> = None;
  for coding in offered {
    let weight = weight(coding.name()).unwrap_or(0.0);
    let limit = best.map_or_else(
      || plain.map_or(0.0, |(_, weight)| *weight),
      |(_, best)| best,
    );
    let is_better = weight > limit || (best.is_none() && weight > 0.0 && weight >= limit);
    if is_better {
      best = Some((*coding, weight));
    }
  }
  best.map(|(coding, _)| coding)
}

/// Packs a body while it passes. Whenever the backend pauses, all that it sent so far goes out.
///
/// # Errors
/// When there is no memory for it.
pub fn pack(body: Body, coding: Coding, level: u8) -> io::Result<Body> {
  let packer = Packer::new(coding, level, body.size_hint().exact())?;
  Ok(Packed::new(body, packer).boxed_unsync())
}

/// Unpacks a body while it passes. A few bytes can stand for a very long text, so it comes out piece
/// by piece, and only as fast as somebody takes them.
///
/// # Errors
/// When there is no memory for it.
pub fn unpack(body: Body, coding: Coding) -> io::Result<Body> {
  let input = Input::default();
  let packed = BufReader::with_capacity(PIECE, input.clone());
  let plain: Box<dyn Read + Send> = match coding {
    Coding::Gzip => Box::new(MultiGzDecoder::new(packed)),
    Coding::Brotli => Box::new(brotli::Decompressor::new(packed, PIECE)),
    Coding::Zstd => Box::new(zstd::stream::read::Decoder::with_buffer(packed)?),
  };
  let unpacked = Unpacked {
    body,
    input,
    plain: Some(plain),
    trailers: None,
  };
  Ok(unpacked.boxed_unsync())
}

/// What came in and nobody has unpacked yet.
#[derive(Clone, Default)]
struct Input(Arc<Mutex<(Bytes, bool)>>);

impl Input {
  fn set(&self, bytes: Bytes, is_last: bool) {
    *self.0.lock().unwrap_or_else(PoisonError::into_inner) = (bytes, is_last);
  }
}

impl Read for Input {
  fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
    let mut input = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    let (bytes, is_last) = &mut *input;
    if bytes.is_empty() && !*is_last {
      return Err(io::ErrorKind::WouldBlock.into());
    }
    let piece = bytes.split_to(buffer.len().min(bytes.len()));
    piece.as_ref().read(buffer)
  }
}

struct Unpacked {
  body: Body,
  input: Input,
  /// Gone at the end.
  plain: Option<Box<dyn Read + Send>>,
  trailers: Option<Frame<Bytes>>,
}

impl Unpacked {
  fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    loop {
      let Some(plain) = &mut self.plain else {
        return Poll::Ready(self.trailers.take().map(Ok));
      };
      let mut piece = vec![0; PIECE];
      match plain.read(&mut piece) {
        Ok(0) => {
          self.plain = None;
          continue;
        }
        Ok(length) => {
          piece.truncate(length);
          return some(piece);
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Err(error) => return Poll::Ready(Some(Err(error.into()))),
      }
      match ready!(Pin::new(&mut self.body).poll_frame(cx)) {
        None => self.input.set(Bytes::new(), true),
        Some(frame) => match frame?.into_data() {
          Ok(data) => self.input.set(data, false),
          Err(trailers) => self.trailers = Some(trailers),
        },
      }
    }
  }
}

impl HttpBody for Unpacked {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    let frame = self.poll(cx);
    if let Poll::Ready(Some(Err(_))) = &frame {
      self.plain = None;
      self.trailers = None;
    }
    frame
  }

  fn is_end_stream(&self) -> bool {
    self.plain.is_none() && self.trailers.is_none()
  }
}

struct Packed {
  body: Body,
  /// Gone at the end.
  packer: Option<Packer>,
  input: Bytes,
  output: Vec<u8>,
  /// Whether something that came in may still wait inside the packer.
  waits: bool,
  /// Whether nothing more comes in.
  is_over: bool,
  trailers: Option<Frame<Bytes>>,
}

impl Packed {
  fn new(body: Body, packer: Packer) -> Self {
    Self {
      body,
      packer: Some(packer),
      input: Bytes::new(),
      output: Vec::new(),
      waits: false,
      is_over: false,
      trailers: None,
    }
  }

  /// Packs what came. `true`: that was all. `false`: the output is full first.
  fn work(&mut self, after: After) -> io::Result<bool> {
    let Some(packer) = &mut self.packer else {
      return Ok(true);
    };
    let mut end = self.output.len();
    self.output.resize(PIECE, 0);
    let mut left = &*self.input;
    let is_done = loop {
      let room = self.output.get_mut(end..).unwrap_or_default();
      if room.is_empty() {
        break false;
      }
      let step = packer.step(&mut left, room, after)?;
      end += step.written;
      if step.is_done {
        break true;
      }
    };
    let used = self.input.len() - left.len();
    self.input.advance(used);
    self.output.truncate(end);
    Ok(is_done)
  }

  fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    loop {
      if self.packer.is_none() {
        return Poll::Ready(self.trailers.take().map(Ok));
      }
      if !self.input.is_empty() {
        self.waits = true;
        if !self.work(After::More)? {
          return some(std::mem::take(&mut self.output));
        }
        continue;
      }
      if self.is_over {
        if self.work(After::End)? {
          self.packer = None;
        }
        if !self.output.is_empty() {
          return some(std::mem::take(&mut self.output));
        }
        continue;
      }
      match Pin::new(&mut self.body).poll_frame(cx) {
        Poll::Ready(Some(frame)) => match frame?.into_data() {
          Ok(data) => self.input = data,
          Err(trailers) => self.trailers = Some(trailers),
        },
        Poll::Ready(None) => self.is_over = true,
        Poll::Pending => {
          if self.waits {
            self.waits = !self.work(After::Pause)?;
            if !self.output.is_empty() {
              return some(std::mem::take(&mut self.output));
            }
          }
          return Poll::Pending;
        }
      }
    }
  }
}

fn some(output: Vec<u8>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
  Poll::Ready(Some(Ok(Frame::data(output.into()))))
}

impl HttpBody for Packed {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    let frame = self.poll(cx);
    if let Poll::Ready(Some(Err(_))) = &frame {
      self.packer = None;
      self.trailers = None;
    }
    frame
  }

  fn is_end_stream(&self) -> bool {
    self.packer.is_none() && self.trailers.is_none()
  }
}

#[cfg(test)]
mod tests {
  use http::{HeaderMap, HeaderValue};

  use super::*;
  use crate::full;

  const ALL: [Coding; 3] = [Coding::Zstd, Coding::Brotli, Coding::Gzip];

  async fn read(body: Body) -> Bytes {
    body.collect().await.expect("a body").to_bytes()
  }

  #[tokio::test]
  async fn what_is_packed_can_be_unpacked() {
    let text: String = (0..50_000)
      .map(|number| format!("line {number}\n"))
      .collect();
    for coding in ALL {
      let packed = read(pack(full(text.clone()), coding, 3).expect("a coder")).await;
      assert!(
        packed.len() < text.len() / 2,
        "{coding:?}: {}",
        packed.len()
      );
      let again = read(unpack(full(packed.clone()), coding).expect("a coder")).await;
      assert_eq!(again, text.as_bytes(), "{coding:?}");
      let empty = read(pack(full(""), coding, 3).expect("a coder")).await;
      assert_eq!(
        read(unpack(full(empty), coding).expect("a coder")).await,
        ""
      );
      let mut broken = unpack(full(packed.slice(..1000)), coding).expect("a coder");
      let mut length = 0;
      while let Some(Ok(frame)) = broken.frame().await {
        length += frame.data_ref().map_or(0, Bytes::len);
      }
      assert!(length < text.len());
    }
  }

  #[tokio::test]
  async fn a_long_text_never_is_in_memory_at_once() {
    for coding in ALL {
      let zeros = vec![0; 20_000_000];
      let packed = read(pack(full(zeros), coding, 3).expect("a coder")).await;
      let mut body = unpack(full(packed), coding).expect("a coder");
      let (mut longest, mut all) = (0, 0);
      while let Some(frame) = body.frame().await {
        let length = frame.expect("a frame").data_ref().map_or(0, Bytes::len);
        (longest, all) = (longest.max(length), all + length);
      }
      assert_eq!(all, 20_000_000);
      assert!(longest <= PIECE, "{coding:?}: {longest}");
    }
  }

  #[tokio::test]
  async fn a_pause_of_the_backend_sends_what_is_there() {
    use http_body_util::channel::Channel;
    for coding in ALL {
      let (mut sender, body) = Channel::<Bytes, BoxError>::new(4);
      let packed = pack(body.boxed_unsync(), coding, 3).expect("a coder");
      let mut plain = unpack(packed, coding).expect("a coder");
      for text in ["first", "second"] {
        sender.send_data(Bytes::from(text)).await.expect("room");
        let frame = plain.frame().await.expect("a frame").expect("no error");
        assert_eq!(frame.data_ref().map(Bytes::as_ref), Some(text.as_bytes()));
      }
    }
  }

  #[test]
  fn the_client_chooses() {
    for (wish, wanted) in [
      ("gzip, deflate, br, zstd", Some(Coding::Zstd)),
      ("gzip;q=1.0, br;q=0.5", Some(Coding::Gzip)),
      ("GZIP", Some(Coding::Gzip)),
      ("*", Some(Coding::Zstd)),
      ("zstd;q=0, *", Some(Coding::Brotli)),
      ("identity, gzip;q=0.5", None),
      ("gzip;q=0", None),
      ("gzip;q=x", None),
      ("deflate", None),
      ("", None),
    ] {
      let mut headers = HeaderMap::new();
      headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static(wish));
      assert_eq!(choose_coding(&headers, &ALL), wanted, "{wish}");
    }
    assert_eq!(choose_coding(&HeaderMap::new(), &ALL), None);
  }
}
