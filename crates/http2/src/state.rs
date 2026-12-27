//! What a connection and its requests share.

use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasherDefault;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::BytesMut;
use http::HeaderMap;
use limentin_base::NameHasher;
use limentin_workers::Buffer;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::frame::{self, Code, LARGEST, LAST, WHOLE_HEAD};
use crate::hpack::Writer;

/// What we take for each request before somebody has used it, in bytes.
pub const STREAM_WINDOW: usize = 256 * 1024;
/// The same for all of them together.
pub const WINDOW: usize = 1024 * 1024;
/// The window that everybody starts with.
pub const FIRST_WINDOW: i64 = 65_535;
/// What waits for the client before nobody may add more, in bytes.
pub const MOST_WAITING: usize = 64 * 1024;
/// Pieces up to this size are copied, which is cheaper than to hand them to the system one by one.
const SMALL: usize = 4 * 1024;
/// Frames that go to the system together.
const AT_ONCE: usize = 4;
/// Requests that we ended, and of which the client may not have heard yet.
const MOST_ENDED: usize = 64;

pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<S: AsyncRead + AsyncWrite + Send + Unpin> Io for S {}

/// One request and its answer.
pub struct Line {
  /// What the client still takes of the answer, in bytes.
  pub window: i64,
  /// What it may still send.
  pub room: usize,
  /// Read by somebody, but the client doesn't know that it may send more.
  used: usize,
  /// The body as far as it came.
  pub inbox: BytesMut,
  /// Of the body, if the client said how long it is.
  pub missing: Option<u64>,
  pub trailers: Option<HeaderMap>,
  /// Nothing more will come.
  pub is_whole: bool,
  /// The client doesn't want it any more, or it broke the rules.
  pub is_reset: bool,
  /// The answer is out.
  pub is_answered: bool,
  /// Nobody reads the body.
  pub is_ignored: bool,
  pub reader: Option<Waker>,
  writer: Option<Waker>,
  pub leaver: Option<Waker>,
}

impl Line {
  pub fn wake(&mut self) {
    for waker in [&mut self.reader, &mut self.writer, &mut self.leaver] {
      if let Some(waker) = waker.take() {
        waker.wake();
      }
    }
  }
}

pub struct State {
  io: Box<dyn Io>,
  /// Frames that nobody has sent yet.
  pub out: Buffer,
  pub writer: Writer,
  /// For the head that is being written.
  block: Vec<u8>,
  pub window: i64,
  /// What the client takes of a new answer.
  pub first_window: i64,
  pub lines: HashMap<u32, Line, BuildHasherDefault<NameHasher>>,
  /// What the client may still send, for all requests together.
  pub room: usize,
  used: usize,
  /// Somebody waits for the window or for room.
  has_waiting: bool,
  needs_flush: bool,
  /// The connection looks at everything before it goes to sleep, so nobody has to wake it.
  pub is_awake: bool,
  waker: Option<Waker>,
  ended: VecDeque<u32>,
  /// Requests that their client gave up, less those that went well.
  pub given_up: usize,
  /// Something went to the client.
  pub was_useful: bool,
}

pub struct Shared(Mutex<State>);

impl Shared {
  pub fn new(io: Box<dyn Io>) -> Self {
    Self(Mutex::new(State {
      io,
      out: Buffer::default(),
      writer: Writer::default(),
      block: Vec::new(),
      window: FIRST_WINDOW,
      first_window: FIRST_WINDOW,
      lines: HashMap::default(),
      room: WINDOW,
      used: 0,
      has_waiting: false,
      needs_flush: false,
      is_awake: true,
      waker: None,
      ended: VecDeque::new(),
      given_up: 0,
      was_useful: false,
    }))
  }

  pub fn lock(&self) -> MutexGuard<'_, State> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner)
  }
}

fn gone() -> io::Error {
  io::ErrorKind::ConnectionReset.into()
}

/// What to wait for in the next call.
fn wait(place: &mut Option<Waker>, cx: &Context<'_>) {
  match place {
    Some(waker) if waker.will_wake(cx.waker()) => {}
    _ => *place = Some(cx.waker().clone()),
  }
}

impl Line {
  pub fn wait_to_read(&mut self, cx: &Context<'_>) {
    wait(&mut self.reader, cx);
  }

  pub fn wait_to_leave(&mut self, cx: &Context<'_>) {
    wait(&mut self.leaver, cx);
  }
}

impl State {
  /// There is something to send.
  fn notice(&mut self) {
    if !self.is_awake
      && let Some(waker) = self.waker.take()
    {
      waker.wake();
    }
  }

  pub fn poll_read(&mut self, cx: &mut Context<'_>, to: &mut Buffer) -> Poll<io::Result<usize>> {
    let mut room = tokio::io::ReadBuf::new(to.room());
    let read = Pin::new(&mut *self.io).poll_read(cx, &mut room);
    let count = room.filled().len();
    to.came(count);
    read.map_ok(|()| count)
  }

  pub fn open(&mut self, id: u32, length: Option<u64>, is_whole: bool) {
    let line = Line {
      window: self.first_window,
      room: STREAM_WINDOW,
      used: 0,
      inbox: BytesMut::new(),
      missing: length,
      trailers: None,
      is_whole,
      is_reset: false,
      is_answered: false,
      is_ignored: false,
      reader: None,
      writer: None,
      leaver: None,
    };
    self.lines.insert(id, line);
  }

  pub fn frame(&mut self, kind: u8, flags: u8, id: u32, payload: &[u8]) {
    self.out.add(&frame::head(kind, flags, id, payload.len()));
    self.out.add(payload);
    self.notice();
  }

  /// Ends a request without an answer. What the client still sends for it doesn't count.
  pub fn reset(&mut self, id: u32, code: Code) {
    self.frame(frame::RESET, 0, id, &(code as u32).to_be_bytes());
    if self.ended.len() >= MOST_ENDED {
      self.ended.pop_front();
    }
    self.ended.push_back(id);
    if let Some(line) = self.lines.get_mut(&id) {
      line.is_reset = true;
      line.wake();
    }
  }

  /// Whether we ended it before the client did.
  pub fn has_ended(&self, id: u32) -> bool {
    self.ended.contains(&id)
  }

  /// The answer is over, however it went.
  pub fn close(&mut self, id: u32, code: Code) {
    let Some(mut line) = self.lines.remove(&id) else {
      return;
    };
    self.used(line.inbox.len());
    if !line.is_reset {
      if !line.is_answered {
        self.reset(id, code);
      } else if !line.is_whole {
        // The rest of the body is of no use any more.
        self.reset(id, Code::Nothing);
      }
    }
    line.wake();
  }

  /// So much of what came isn't here any more, and the client may send more.
  pub fn used(&mut self, count: usize) {
    self.used += count;
    if self.used >= WINDOW / 2 {
      let count = std::mem::take(&mut self.used);
      self.room += count;
      let count = u32::try_from(count).unwrap_or(0);
      self.frame(frame::WINDOW, 0, 0, &count.to_be_bytes());
    }
  }

  /// The same for one request.
  pub fn used_by(&mut self, id: u32, count: usize) {
    if let Some(line) = self.lines.get_mut(&id) {
      line.used += count;
      if line.used >= STREAM_WINDOW / 2 && !line.is_whole && !line.is_reset {
        let count = std::mem::take(&mut line.used);
        line.room += count;
        let count = u32::try_from(count).unwrap_or(0);
        self.frame(frame::WINDOW, 0, id, &count.to_be_bytes());
      }
    }
    self.used(count);
  }

  /// Sends the head of an answer. Names may have capital letters.
  pub fn head<'a>(
    &mut self,
    id: u32,
    status: u16,
    fields: impl Iterator<Item = (&'a str, &'a [u8])>,
    is_all: bool,
  ) -> io::Result<()> {
    let line = self.lines.get_mut(&id).filter(|line| !line.is_reset);
    line.ok_or_else(gone)?.is_answered |= is_all;
    let mut block = std::mem::take(&mut self.block);
    self.writer.status(status, &mut block);
    self.put_fields(fields, &mut block);
    self.put_block(id, block, is_all);
    Ok(())
  }

  pub fn trailers(&mut self, id: u32, trailers: &HeaderMap) -> io::Result<()> {
    let line = self.lines.get_mut(&id).filter(|line| !line.is_reset);
    line.ok_or_else(gone)?.is_answered = true;
    let mut block = std::mem::take(&mut self.block);
    self.writer.begin(&mut block);
    let fields = trailers.iter();
    let fields = fields.map(|(name, value)| (name.as_str(), value.as_bytes()));
    self.put_fields(fields, &mut block);
    self.put_block(id, block, true);
    Ok(())
  }

  fn put_fields<'a>(
    &mut self,
    fields: impl Iterator<Item = (&'a str, &'a [u8])>,
    block: &mut Vec<u8>,
  ) {
    let mut small = [0; 64];
    for (name, value) in fields {
      if !name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        self.writer.field(name.as_bytes(), value, block);
      } else if let Some(small) = small.get_mut(..name.len()) {
        small.copy_from_slice(name.as_bytes());
        small.make_ascii_lowercase();
        self.writer.field(small, value, block);
      } else {
        let name = name.to_ascii_lowercase();
        self.writer.field(name.as_bytes(), value, block);
      }
    }
  }

  fn put_block(&mut self, id: u32, mut block: Vec<u8>, is_last: bool) {
    let last = if is_last { LAST } else { 0 };
    let mut pieces = block.chunks(LARGEST).peekable();
    let mut kind = frame::HEADERS;
    while let Some(piece) = pieces.next() {
      let mut flags = if kind == frame::HEADERS { last } else { 0 };
      if pieces.peek().is_none() {
        flags |= WHOLE_HEAD;
      }
      self.frame(kind, flags, id, piece);
      kind = frame::CONTINUATION;
    }
    block.clear();
    self.block = block;
    self.was_useful = true;
  }

  /// Sends a piece of an answer, as much of it as the client takes now.
  pub fn poll_data(
    &mut self,
    cx: &mut Context<'_>,
    id: u32,
    data: &[u8],
    is_last: bool,
  ) -> Poll<io::Result<usize>> {
    let line = self.lines.get_mut(&id).filter(|line| !line.is_reset);
    let Some(line) = line else {
      return Poll::Ready(Err(gone()));
    };
    if data.is_empty() {
      if is_last && !std::mem::replace(&mut line.is_answered, true) {
        self.frame(frame::DATA, LAST, id, &[]);
      }
      return Poll::Ready(Ok(0));
    }
    let window = usize::try_from(line.window.min(self.window)).unwrap_or(0);
    let count = window.min(data.len()).min(AT_ONCE * LARGEST);
    if count == 0 || self.out.bytes().len() >= MOST_WAITING {
      wait(&mut line.writer, cx);
      self.has_waiting = true;
      return Poll::Pending;
    }
    let is_last = is_last && count == data.len();
    line.is_answered |= is_last;
    let taken = i64::try_from(count).unwrap_or(0);
    line.window -= taken;
    self.window -= taken;
    self.was_useful = true;
    let data = data.get(..count).unwrap_or_default();
    if count <= SMALL {
      self.frame(frame::DATA, if is_last { LAST } else { 0 }, id, data);
      return Poll::Ready(Ok(count));
    }
    self.send_now(cx, id, data, is_last);
    self.notice();
    Poll::Ready(Ok(count))
  }

  /// Hands everything to the system. What it doesn't take waits.
  fn send_now(&mut self, cx: &mut Context<'_>, id: u32, data: &[u8], is_last: bool) {
    let mut heads = [[0; frame::HEAD]; AT_ONCE];
    let pieces = data.chunks(LARGEST);
    let count = pieces.len();
    for (number, (head, piece)) in heads.iter_mut().zip(pieces.clone()).enumerate() {
      let flags = if is_last && number + 1 == count {
        LAST
      } else {
        0
      };
      *head = frame::head(frame::DATA, flags, id, piece.len());
    }
    let mut slices = [IoSlice::new(&[]); 1 + 2 * AT_ONCE];
    let all = std::iter::once(self.out.bytes());
    let all = all.chain(
      heads
        .iter()
        .zip(pieces)
        .flat_map(|(head, piece)| [&head[..], piece]),
    );
    let mut used = 0;
    for (slice, piece) in slices.iter_mut().zip(all) {
      *slice = IoSlice::new(piece);
      used += 1;
    }
    let slices = slices.get(..used).unwrap_or_default();
    let written = Pin::new(&mut *self.io).poll_write_vectored(cx, slices);
    // An error comes again when the connection itself writes.
    let mut written = match written {
      Poll::Ready(Ok(count)) => count,
      _ => 0,
    };
    self.needs_flush |= written > 0;
    let waited = self.out.bytes().len();
    self.out.used(written);
    written = written.saturating_sub(waited);
    for (head, piece) in heads.iter().zip(data.chunks(LARGEST)) {
      for piece in [&head[..], piece] {
        let left = piece.get(written.min(piece.len())..).unwrap_or_default();
        written = written.saturating_sub(piece.len());
        self.out.add(left);
      }
    }
  }

  /// Sends what waits. Afterwards somebody has to wake the connection if there is more.
  pub fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.is_awake = false;
    wait(&mut self.waker, cx);
    while !self.out.is_empty() {
      match Pin::new(&mut *self.io).poll_write(cx, self.out.bytes()) {
        Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
        Poll::Ready(Ok(count)) => {
          self.out.used(count);
          self.needs_flush = true;
        }
        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
        Poll::Pending => return Poll::Pending,
      }
    }
    self.out.let_go();
    if self.has_waiting && self.window > 0 {
      self.go_on();
    }
    if self.needs_flush {
      match Pin::new(&mut *self.io).poll_flush(cx) {
        Poll::Ready(Ok(())) => self.needs_flush = false,
        other => return other,
      }
    }
    Poll::Ready(Ok(()))
  }

  /// Wakes everybody who waits to send something.
  pub fn go_on(&mut self) {
    if !std::mem::take(&mut self.has_waiting) {
      return;
    }
    for line in self.lines.values_mut() {
      if let Some(waker) = line.writer.take() {
        waker.wake();
      }
    }
  }

  pub fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut *self.io).poll_shutdown(cx)
  }
}
