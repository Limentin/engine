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

/// Where bytes come from.
pub trait Source {
  /// The next ones. `Ok(None)`: that was all, `Err`: the other side gave up.
  fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, Ended>>;

  /// Asks the other side to send nothing more.
  fn stop(&mut self, code: Code);
}

impl Source for RecvStream {
  fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, Ended>> {
    // It keeps nothing between two calls, so a new one each time loses nothing.
    let read = ready!(pin!(self.read_chunk(usize::MAX, true)).poll(cx));
    let read = read.map(|piece| piece.map(|piece| piece.bytes));
    Poll::Ready(read.map_err(|_| Ended))
  }

  fn stop(&mut self, code: Code) {
    let _ = RecvStream::stop(self, var_int(code.value()));
  }
}

/// The bytes of a stream, in the pieces in which they came.
pub struct Pieces<S = RecvStream> {
  stream: S,
  /// What came and wasn't used yet.
  rest: Bytes,
  /// The client said that it was all.
  is_all: bool,
}

impl<S: Source> Pieces<S> {
  pub fn new(stream: S) -> Self {
    Self {
      stream,
      rest: Bytes::new(),
      is_all: false,
    }
  }

  pub fn stop(&mut self, code: Code) {
    self.stream.stop(code);
  }

  /// Waits for more.
  fn poll_more(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Ended>> {
    let Some(piece) = ready!(self.stream.poll_next(cx))? else {
      self.is_all = true;
      return Poll::Ready(Err(Ended));
    };
    self.rest = if self.rest.is_empty() {
      piece
    } else {
      // Somebody who sends bytes one by one must not have them copied again and again.
      let rest = std::mem::take(&mut self.rest).try_into_mut();
      let mut rest = rest.unwrap_or_else(|shared| BytesMut::from(&shared[..]));
      rest.extend_from_slice(&piece);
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
pub struct Incoming<S: Source = RecvStream> {
  pieces: Pieces<S>,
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

impl<S: Source> Drop for Incoming<S> {
  fn drop(&mut self) {
    if !self.pieces.is_all {
      // An answer can be complete without the rest of its request (RFC 9114, section 4.1).
      self.pieces.stop(Code::H3_NO_ERROR);
    }
  }
}

impl<S: Source> Incoming<S> {
  pub fn new(stream: S) -> Self {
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
          // Empty frames are allowed, but not for ever.
          self.unknown = if matches!(kind, DATA | HEADERS) && length > 0 {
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

/// For `fuzz/`: reads a request to its end, and says how long its body was.
#[cfg(fuzzing)]
pub async fn try_request(source: impl Source) -> Option<usize> {
  use std::future::poll_fn;
  let mut incoming = Incoming::new(source);
  let mut fields = Fields::new(LARGEST_HEAD);
  poll_fn(|cx| incoming.poll_head(cx, &mut fields))
    .await
    .ok()?;
  let head = limentin_message::Head::read(&fields).ok()?;
  incoming.expect_length(head.length);
  let mut length = 0;
  while let Some(piece) = poll_fn(|cx| incoming.poll_piece(cx)).await.ok()? {
    if let Piece::Data(data) = piece {
      length += data.len();
    }
  }
  let said = head.length.unwrap_or(length as u64);
  assert_eq!(said, length as u64, "not as long as the client said");
  Some(length)
}

#[cfg(test)]
pub mod tests {
  use std::future::poll_fn;

  use super::*;

  /// Bytes that come so many at a time.
  pub struct Cut {
    left: Bytes,
    at_a_time: usize,
    is_given_up: bool,
  }

  impl Cut {
    pub fn new(bytes: &[u8], at_a_time: usize) -> Self {
      Self {
        left: Bytes::copy_from_slice(bytes),
        at_a_time,
        is_given_up: false,
      }
    }
  }

  impl Source for Cut {
    fn poll_next(&mut self, _: &mut Context<'_>) -> Poll<Result<Option<Bytes>, Ended>> {
      if self.left.is_empty() {
        return Poll::Ready(if self.is_given_up {
          Err(Ended)
        } else {
          Ok(None)
        });
      }
      let count = self.at_a_time.min(self.left.len());
      Poll::Ready(Ok(Some(self.left.split_to(count))))
    }

    fn stop(&mut self, _: Code) {}
  }

  /// `:method: GET` and `:path: /`, without anything that has to be there too.
  const HEAD: [u8; 6] = [1, 4, 0, 0, 0xd1, 0xc1];

  /// The body and the number of trailers, whole and byte by byte.
  async fn read(length: Option<u64>, after_head: &[u8]) -> Result<(Vec<u8>, usize), Broken> {
    let bytes = [&HEAD, after_head].concat();
    let mut all = Vec::new();
    for at_a_time in [1, 3, bytes.len()] {
      let mut incoming = Incoming::new(Cut::new(&bytes, at_a_time));
      let mut fields = Fields::new(LARGEST_HEAD);
      poll_fn(|cx| incoming.poll_head(cx, &mut fields)).await?;
      assert_eq!(fields.iter().count(), 2);
      incoming.expect_length(length);
      let (mut body, mut trailers) = (Vec::new(), 0);
      all.push(loop {
        match poll_fn(|cx| incoming.poll_piece(cx)).await {
          Ok(Some(Piece::Data(data))) => body.extend_from_slice(&data),
          Ok(Some(Piece::Trailers(some))) => trailers += some.len(),
          Ok(None) => break Ok((body, trailers)),
          Err(broken) => break Err(broken),
        }
      });
    }
    assert!(all.iter().all(|one| *one == all[0]), "{all:?}");
    all.swap_remove(0)
  }

  fn good(body: &[u8], trailers: usize) -> Result<(Vec<u8>, usize), Broken> {
    Ok((body.to_vec(), trailers))
  }

  #[tokio::test]
  async fn a_body_can_have_many_frames_and_unknown_ones_between_them() {
    assert_eq!(read(None, &[]).await, good(b"", 0));
    let two = [0, 2, b'a', b'b', 33, 3, 9, 9, 9, 0, 0, 0, 1, b'c'];
    assert_eq!(read(None, &two).await, good(b"abc", 0));
    assert_eq!(read(Some(3), &two).await, good(b"abc", 0));
    // `x: y` without any compression.
    let trailers = [0, 1, b'a', 1, 6, 0, 0, 0x21, b'x', 1, b'y', 33, 0];
    assert_eq!(read(None, &trailers).await, good(b"a", 1));
  }

  #[tokio::test]
  async fn a_body_is_as_long_as_the_client_said() {
    let body = [0, 3, b'a', b'b', b'c'];
    let wrong = Err(Broken::Request(Code::H3_MESSAGE_ERROR));
    assert_eq!(read(Some(3), &body).await, good(b"abc", 0));
    assert_eq!(read(Some(2), &body).await, wrong);
    assert_eq!(read(Some(4), &body).await, wrong);
  }

  #[tokio::test]
  async fn refuses_frames_in_the_wrong_place() {
    let unexpected = Err(Broken::Connection(Code::H3_FRAME_UNEXPECTED));
    for kind in (2..=9).chain([13]) {
      assert_eq!(read(None, &[kind, 0]).await, unexpected, "{kind}");
    }
    let trailers = [1, 6, 0, 0, 0x21, b'x', 1, b'y'];
    assert_eq!(read(None, &trailers).await, good(b"", 1));
    for more in [&[0, 1, b'a'][..], &trailers] {
      assert_eq!(read(None, &[&trailers, more].concat()).await, unexpected);
    }
    let mut early = Incoming::new(Cut::new(&[0, 1, b'a'], 1));
    let mut fields = Fields::new(LARGEST_HEAD);
    let read = poll_fn(|cx| early.poll_head(cx, &mut fields)).await;
    assert_eq!(read, Err(Broken::Connection(Code::H3_FRAME_UNEXPECTED)));
  }

  #[tokio::test]
  async fn refuses_frames_that_are_cut() {
    let cut = Err(Broken::Connection(Code::H3_FRAME_ERROR));
    for rest in [&[0, 3, b'a'][..], &[0], &[33, 5, 1], &[0x40], &[1, 6, 0]] {
      assert_eq!(read(None, rest).await, cut, "{rest:?}");
    }
    let mut left = Cut::new(&[1], 1);
    left.is_given_up = true;
    let mut fields = Fields::new(LARGEST_HEAD);
    let mut left = Incoming::new(left);
    let read = poll_fn(|cx| left.poll_head(cx, &mut fields)).await;
    assert_eq!(read, Err(Broken::Off));
  }

  #[tokio::test]
  async fn unknown_frames_and_heads_have_a_limit() {
    // 33 with 128 KB, less the two bytes that each frame counts for.
    let unknown = |length: u32| {
      let mut frame = vec![33];
      frame.extend_from_slice(&(length | 0x8000_0000).to_be_bytes());
      frame.resize(frame.len() + length as usize, 0);
      frame
    };
    let most = u32::try_from(MOST_UNKNOWN).expect("small");
    let too_much = Err(Broken::Connection(Code::H3_EXCESSIVE_LOAD));
    assert_eq!(read(None, &unknown(most - 2)).await, good(b"", 0));
    assert_eq!(read(None, &unknown(most - 1)).await, too_much);
    let many = [unknown(most / 2), unknown(most / 2)].concat();
    assert_eq!(read(None, &many).await, too_much);
    let empty = [0, 0].repeat(MOST_UNKNOWN as usize / 2);
    assert_eq!(read(None, &empty).await, good(b"", 0));
    assert_eq!(read(None, &[&empty[..], &[0, 0]].concat()).await, too_much);
    let long = [1, 0x80, 2, 0, 1];
    assert_eq!(
      read(None, &long).await,
      Err(Broken::Request(Code::H3_EXCESSIVE_LOAD))
    );
  }
}
