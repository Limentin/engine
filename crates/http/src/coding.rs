use std::error::Error;
use std::io::{self, BufReader, Read, Write};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use brotli::CompressorWriter;
use bytes::Bytes;
use flate2::Compression;
use flate2::bufread::MultiGzDecoder;
use flate2::write::GzEncoder;
use http::{HeaderMap, header};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use limentin_config::Coding;
use zstd::zstd_safe::CParameter;

use crate::Body;

type BoxError = Box<dyn Error + Send + Sync>;

/// Output is passed on in pieces of about this size.
const PIECE: usize = 16 * 1024;

/// How much memory packing may take: a window of 512 KB.
const WINDOW: u32 = 19;
/// Packing happens while the client waits, so none of these is the hardest level.
const GZIP_LEVEL: u32 = 5;
const BROTLI_LEVEL: u32 = 4;
const ZSTD_LEVEL: i32 = 3;

/// The first of `offered` that the client likes best. `None` if it wants the plain text.
#[must_use]
pub fn choose_coding(headers: &HeaderMap, offered: &[Coding]) -> Option<Coding> {
  let wishes: Vec<(String, f32)> = headers
    .get_all(header::ACCEPT_ENCODING)
    .iter()
    .filter_map(|value| value.to_str().ok())
    .flat_map(|value| value.split(','))
    .map(|wish| {
      let (name, more) = wish.split_once(';').unwrap_or((wish, ""));
      let weight = more
        .trim()
        .strip_prefix("q=")
        .map_or(Some(1.0), |q| q.parse().ok());
      (name.trim().to_ascii_lowercase(), weight.unwrap_or(0.0))
    })
    .collect();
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
pub fn pack(body: Body, coding: Coding) -> io::Result<Body> {
  let output = Vec::new();
  let coder = match coding {
    Coding::Gzip => Coder::Gzip(GzEncoder::new(output, Compression::new(GZIP_LEVEL))),
    Coding::Brotli => Coder::Brotli(Box::new(CompressorWriter::new(
      output,
      PIECE,
      BROTLI_LEVEL,
      WINDOW,
    ))),
    Coding::Zstd => {
      let mut encoder = zstd::stream::write::Encoder::new(output, ZSTD_LEVEL)?;
      encoder.set_parameter(CParameter::WindowLog(WINDOW))?;
      Coder::Zstd(encoder)
    }
  };
  Ok(Packed::new(body, coder).boxed_unsync())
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

enum Coder {
  Gzip(GzEncoder<Vec<u8>>),
  Brotli(Box<CompressorWriter<Vec<u8>>>),
  Zstd(zstd::stream::write::Encoder<'static, Vec<u8>>),
}

impl Coder {
  fn writer(&mut self) -> &mut dyn Write {
    match self {
      Self::Gzip(coder) => coder,
      Self::Brotli(coder) => coder,
      Self::Zstd(coder) => coder,
    }
  }

  fn output(&mut self) -> &mut Vec<u8> {
    match self {
      Self::Gzip(coder) => coder.get_mut(),
      Self::Brotli(coder) => coder.get_mut(),
      Self::Zstd(coder) => coder.get_mut(),
    }
  }

  fn finish(self) -> io::Result<Vec<u8>> {
    match self {
      Self::Gzip(coder) => coder.finish(),
      Self::Brotli(coder) => Ok(coder.into_inner()),
      Self::Zstd(coder) => coder.finish(),
    }
  }
}

struct Packed {
  body: Body,
  /// Gone at the end.
  coder: Option<Coder>,
  input: Bytes,
  /// Whether something that came in may still wait inside the coder.
  waits: bool,
  trailers: Option<Frame<Bytes>>,
}

impl Packed {
  fn new(body: Body, coder: Coder) -> Self {
    Self {
      body,
      coder: Some(coder),
      input: Bytes::new(),
      waits: false,
      trailers: None,
    }
  }

  fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    loop {
      let Some(coder) = &mut self.coder else {
        return Poll::Ready(self.trailers.take().map(Ok));
      };
      if !self.input.is_empty() {
        let piece = self.input.split_to(PIECE.min(self.input.len()));
        coder.writer().write_all(&piece)?;
        self.waits = true;
        if coder.output().len() >= PIECE {
          return some(std::mem::take(coder.output()));
        }
        continue;
      }
      match Pin::new(&mut self.body).poll_frame(cx) {
        Poll::Ready(Some(frame)) => match frame?.into_data() {
          Ok(data) => self.input = data,
          Err(trailers) => self.trailers = Some(trailers),
        },
        Poll::Ready(None) => {
          let Some(coder) = self.coder.take() else {
            continue;
          };
          let rest = coder.finish()?;
          if !rest.is_empty() {
            return some(rest);
          }
        }
        Poll::Pending => {
          if std::mem::replace(&mut self.waits, false) {
            coder.writer().flush()?;
            if !coder.output().is_empty() {
              return some(std::mem::take(coder.output()));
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
      self.coder = None;
      self.trailers = None;
    }
    frame
  }

  fn is_end_stream(&self) -> bool {
    self.coder.is_none() && self.trailers.is_none()
  }
}

#[cfg(test)]
mod tests {
  use http::HeaderValue;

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
      let packed = read(pack(full(text.clone()), coding).expect("a coder")).await;
      assert!(
        packed.len() < text.len() / 2,
        "{coding:?}: {}",
        packed.len()
      );
      let again = read(unpack(full(packed.clone()), coding).expect("a coder")).await;
      assert_eq!(again, text.as_bytes(), "{coding:?}");
      let empty = read(pack(full(""), coding).expect("a coder")).await;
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
      let packed = read(pack(full(zeros), coding).expect("a coder")).await;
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
      let packed = pack(body.boxed_unsync(), coding).expect("a coder");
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
