//! What a client sends for a request: frames, cut anywhere.

use std::pin::pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use h3::error::Code;
use http::HeaderMap;
use limentin_message::{Fields, trailers};
use quinn::RecvStream;

use crate::qpack;
use crate::requests::{DATA, HEADERS, LARGEST_HEAD};
use crate::transport::var_int;
use crate::varint;

/// What a client may send in a row that nobody has asked for, in bytes.
const MOST_UNKNOWN: u64 = 128 * 1024;
/// The largest packed head that we read. One that is only a little too long gets an answer.
const LARGEST_BLOCK: usize = 2 * LARGEST_HEAD;

/// Nothing more will come.
#[derive(Debug, Eq, PartialEq)]
pub struct Ended;

/// Why a request can't go on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Broken {
  /// The client did something that ends all of its requests.
  Connection(Code),
  Request(Code),
  /// The client gave it up.
  Off,
}

/// The bytes of a stream, in the pieces in which they came.
pub struct Pieces {
  stream: RecvStream,
  /// What came and wasn't used yet.
  rest: Bytes,
  /// The client said that it was all.
  is_all: bool,
}

impl Pieces {
  pub fn new(stream: RecvStream) -> Self {
    Self {
      stream,
      rest: Bytes::new(),
      is_all: false,
    }
  }

  pub fn stop(&mut self, code: Code) {
    let _ = self.stream.stop(var_int(code.value()));
  }

  /// Waits for more.
  fn poll_more(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Ended>> {
    // It keeps nothing between two calls, so a new one each time loses nothing.
    let read = ready!(pin!(self.stream.read_chunk(usize::MAX, true)).poll(cx));
    let Ok(piece) = read else {
      return Poll::Ready(Err(Ended));
    };
    let Some(piece) = piece else {
      self.is_all = true;
      return Poll::Ready(Err(Ended));
    };
    self.rest = if self.rest.is_empty() {
      piece.bytes
    } else {
      // Somebody who sends bytes one by one must not have them copied again and again.
      let rest = std::mem::take(&mut self.rest).try_into_mut();
      let mut rest = rest.unwrap_or_else(|shared| BytesMut::from(&shared[..]));
      rest.extend_from_slice(&piece.bytes);
      rest.freeze()
    };
    Poll::Ready(Ok(()))
  }

  pub fn poll_number(&mut self, cx: &mut Context<'_>) -> Poll<Result<u64, Ended>> {
    loop {
      let mut rest = &self.rest[..];
      if let Some(number) = varint::take(&mut rest) {
        self.rest.advance(self.rest.len() - rest.len());
        return Poll::Ready(Ok(number));
      }
      ready!(self.poll_more(cx))?;
    }
  }

  /// `length` bytes, once they are all there.
  pub fn poll_exactly(
    &mut self,
    cx: &mut Context<'_>,
    length: usize,
  ) -> Poll<Result<Bytes, Ended>> {
    while self.rest.len() < length {
      ready!(self.poll_more(cx))?;
    }
    Poll::Ready(Ok(self.rest.split_to(length)))
  }

  /// What is there, but no more than `most` bytes.
  pub fn poll_some(&mut self, cx: &mut Context<'_>, most: u64) -> Poll<Result<Bytes, Ended>> {
    if self.rest.is_empty() && most > 0 {
      ready!(self.poll_more(cx))?;
    }
    let length = usize::try_from(most).unwrap_or(usize::MAX);
    Poll::Ready(Ok(self.rest.split_to(length.min(self.rest.len()))))
  }

  /// Throws away what comes.
  pub fn poll_skip(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Ended>> {
    self.rest = Bytes::new();
    self.poll_more(cx)
  }
}

/// The next thing in the body of a request.
pub enum Piece {
  Data(Bytes),
  Trailers(HeaderMap),
}

/// Where we are in the frames of a request.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Place {
  Between,
  /// After the kind of a frame.
  Kind(u64),
  /// In a frame, with so many bytes to come.
  Inside(u64, u64),
  /// After the trailers.
  Last,
  Over,
}

/// A request as it comes in.
pub struct Incoming {
  pieces: Pieces,
  place: Place,
  has_head: bool,
  /// Of the body, if the client said how long it is.
  missing: Option<u64>,
  /// Bytes of frames that we don't know, since the last one that we do.
  unknown: u64,
  /// What was read before anybody asked for it.
  first: BytesMut,
  trailers: Option<HeaderMap>,
  broken: Option<Broken>,
}

impl Drop for Incoming {
  fn drop(&mut self) {
    if !self.pieces.is_all {
      // An answer can be complete without the rest of its request (RFC 9114, section 4.1).
      self.pieces.stop(Code::H3_NO_ERROR);
    }
  }
}

impl Incoming {
  pub fn new(stream: RecvStream) -> Self {
    Self {
      pieces: Pieces::new(stream),
      place: Place::Between,
      has_head: false,
      missing: None,
      unknown: 0,
      first: BytesMut::new(),
      trailers: None,
      broken: None,
    }
  }

  pub fn expect_length(&mut self, length: Option<u64>) {
    self.missing = length;
  }

  pub fn stop(&mut self, code: Code) {
    self.pieces.stop(code);
    self.pieces.is_all = true;
    self.place = Place::Over;
  }

  /// Waits for the next frame that we know. `None`: there is no other one.
  fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<(u64, u64)>, Broken>> {
    loop {
      match self.place {
        Place::Between | Place::Last => {
          let is_last = self.place == Place::Last;
          let Ok(kind) = ready!(self.pieces.poll_number(cx)) else {
            let is_cut = !self.pieces.rest.is_empty();
            self.place = Place::Over;
            return Poll::Ready(match (self.pieces.is_all, is_cut) {
              (true, false) => Ok(None),
              (true, true) => Err(Broken::Connection(Code::H3_FRAME_ERROR)),
              _ => Err(Broken::Off),
            });
          };
          // Those of other streams, those of HTTP/2, and anything that we know after the trailers.
          let is_wrong = matches!(kind, 2..=9 | 13)
            || kind == DATA && !self.has_head
            || is_last && matches!(kind, DATA | HEADERS);
          if is_wrong {
            return Poll::Ready(Err(Broken::Connection(Code::H3_FRAME_UNEXPECTED)));
          }
          self.place = Place::Kind(kind);
        }
        Place::Kind(kind) => {
          let length = ready!(self.pieces.poll_number(cx));
          let length = length.map_err(|Ended| self.cut_off())?;
          self.place = Place::Inside(kind, length);
          self.unknown = if matches!(kind, DATA | HEADERS) {
            0
          } else {
            self.unknown.saturating_add(length).saturating_add(2)
          };
          if self.unknown > MOST_UNKNOWN {
            return Poll::Ready(Err(Broken::Connection(Code::H3_EXCESSIVE_LOAD)));
          }
        }
        Place::Inside(kind @ (DATA | HEADERS), left) => return Poll::Ready(Ok(Some((kind, left)))),
        Place::Inside(kind, left) => {
          let skipped = ready!(self.pieces.poll_some(cx, left));
          let left = left - skipped.map_err(|Ended| self.cut_off())?.len() as u64;
          self.place = match left {
            0 => Place::Between,
            _ => Place::Inside(kind, left),
          };
        }
        Place::Over => return Poll::Ready(Ok(None)),
      }
    }
  }

  /// The client stopped in the middle of a frame.
  fn cut_off(&mut self) -> Broken {
    self.place = Place::Over;
    if self.pieces.is_all {
      Broken::Connection(Code::H3_FRAME_ERROR)
    } else {
      Broken::Off
    }
  }

  fn poll_fields(
    &mut self,
    cx: &mut Context<'_>,
    length: u64,
    to: &mut Fields,
  ) -> Poll<Result<(), Broken>> {
    let length = usize::try_from(length).ok();
    let Some(length) = length.filter(|length| *length <= LARGEST_BLOCK) else {
      return Poll::Ready(Err(Broken::Request(Code::H3_EXCESSIVE_LOAD)));
    };
    let block = ready!(self.pieces.poll_exactly(cx, length));
    let block = block.map_err(|Ended| self.cut_off())?;
    let read = qpack::read(&block, to);
    let wrong = Broken::Connection(Code::QPACK_DECOMPRESSION_FAILED);
    Poll::Ready(read.map_err(|_| wrong))
  }

  /// Reads everything before the body.
  pub fn poll_head(&mut self, cx: &mut Context<'_>, to: &mut Fields) -> Poll<Result<(), Broken>> {
    let Some((_, length)) = ready!(self.poll_frame(cx))? else {
      return Poll::Ready(Err(Broken::Request(Code::H3_REQUEST_INCOMPLETE)));
    };
    ready!(self.poll_fields(cx, length, to))?;
    self.place = Place::Between;
    self.has_head = true;
    Poll::Ready(Ok(()))
  }

  /// The next piece of the body. `None`: that was all.
  fn poll_new(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Piece>, Broken>> {
    loop {
      let Some((kind, left)) = ready!(self.poll_frame(cx))? else {
        return Poll::Ready(match self.missing {
          Some(1..) => Err(Broken::Request(Code::H3_MESSAGE_ERROR)),
          _ => Ok(None),
        });
      };
      if kind == HEADERS {
        let mut fields = Fields::new(LARGEST_HEAD);
        ready!(self.poll_fields(cx, left, &mut fields))?;
        self.place = Place::Last;
        let trailers = trailers(&fields).ok().filter(|_| !fields.is_too_long());
        let trailers = trailers.ok_or(Broken::Request(Code::H3_MESSAGE_ERROR))?;
        return Poll::Ready(Ok(Some(Piece::Trailers(trailers))));
      }
      let data = ready!(self.pieces.poll_some(cx, left));
      let data = data.map_err(|Ended| self.cut_off())?;
      let length = data.len() as u64;
      self.place = match left - length {
        0 => Place::Between,
        left => Place::Inside(kind, left),
      };
      if let Some(missing) = &mut self.missing {
        let left = missing.checked_sub(length);
        *missing = left.ok_or(Broken::Request(Code::H3_MESSAGE_ERROR))?;
      }
      if !data.is_empty() {
        return Poll::Ready(Ok(Some(Piece::Data(data))));
      }
      // An empty one may come, but not for ever.
      self.unknown += 2;
    }
  }

  /// Reads until there is some data, or it is sure that there is none. What went wrong comes from
  /// [`Incoming::poll_piece`].
  pub fn poll_start(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    if !self.first.is_empty() || self.trailers.is_some() || self.broken.is_some() {
      return Poll::Ready(());
    }
    match ready!(self.poll_new(cx)) {
      Ok(Some(Piece::Data(data))) => self.first = data.into(),
      Ok(Some(Piece::Trailers(trailers))) => self.trailers = Some(trailers),
      Ok(None) => {}
      Err(broken) => self.broken = Some(broken),
    }
    Poll::Ready(())
  }

  /// Takes the body once all of it is there. `None`: it is something else than a short body.
  pub fn poll_whole(&mut self, cx: &mut Context<'_>, most: usize) -> Poll<Option<BytesMut>> {
    loop {
      if self.first.len() > most || self.trailers.is_some() {
        return Poll::Ready(None);
      }
      match ready!(self.poll_new(cx)) {
        Ok(Some(Piece::Data(data))) if self.first.is_empty() => self.first = data.into(),
        Ok(Some(Piece::Data(data))) => self.first.extend_from_slice(&data),
        Ok(Some(Piece::Trailers(trailers))) => self.trailers = Some(trailers),
        Ok(None) => return Poll::Ready(Some(std::mem::take(&mut self.first))),
        Err(broken) => {
          self.broken = Some(broken);
          return Poll::Ready(None);
        }
      }
    }
  }

  pub fn poll_piece(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Piece>, Broken>> {
    if !self.first.is_empty() {
      let data = std::mem::take(&mut self.first).freeze();
      return Poll::Ready(Ok(Some(Piece::Data(data))));
    }
    if let Some(trailers) = self.trailers.take() {
      return Poll::Ready(Ok(Some(Piece::Trailers(trailers))));
    }
    if let Some(broken) = self.broken {
      return Poll::Ready(Err(broken));
    }
    self.poll_new(cx)
  }

  pub fn is_over(&self) -> bool {
    let is_empty = self.first.is_empty() && self.trailers.is_none();
    self.place == Place::Over && is_empty && self.broken.is_none()
  }

  /// How long the rest is, if somebody knows.
  pub fn length(&self) -> Option<u64> {
    let there = self.first.len() as u64;
    match self.missing {
      Some(missing) => Some(missing.saturating_add(there)),
      None if self.place == Place::Over => Some(there),
      None => None,
    }
  }
}
