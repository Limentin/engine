//! What the frames of a client mean.

use std::time::Duration;

use limentin_message::{Fields, Head, trailers};
use tokio::time::Instant;

use crate::frame::{self, Code, Frame, LAST, WHOLE_HEAD, WITH_PRIORITY};
use crate::hpack::{Reader, TABLE};
use crate::state::{FIRST_WINDOW, STREAM_WINDOW, State, WINDOW};

/// Every client begins with it.
pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Open requests of one client.
pub const MOST_STREAMS: usize = 128;
/// The largest head, in bytes.
pub const LARGEST_HEAD: usize = 64 * 1024;
/// Pieces of one head after the first.
const MOST_PIECES: usize = 32;
/// Requests that a client may give up, more than those that it waits for.
const MOST_GIVEN_UP: usize = 200;
/// Frames in a row that bring nobody anything.
const MOST_USELESS: usize = 10_000;
/// The content of the ping that asks whether a client has heard our goodbye, and of the others.
pub const GOODBYE: [u8; 8] = *b"goodbye!";
pub const ALIVE: [u8; 8] = *b"alive???";

const LARGEST_WINDOW: i64 = 0x7fff_ffff;

/// What to do because of a frame.
#[derive(Default)]
pub struct News {
  /// A request that somebody has to answer, and its number.
  pub request: Option<(u32, Head)>,
  /// The client knows that the connection will be over.
  pub has_heard_goodbye: bool,
}

/// A head that comes in pieces.
struct Partial {
  id: u32,
  is_last: bool,
  block: Vec<u8>,
  pieces: usize,
  since: Instant,
}

/// What we know about a client from its frames.
#[derive(Default)]
pub struct Reading {
  reader: Reader,
  partial: Option<Partial>,
  has_begun: bool,
  /// The newest request.
  pub last: u32,
  useless: usize,
  /// It won't ask for anything more.
  pub is_leaving: bool,
  /// Nothing after `last` gets an answer.
  pub is_closed: bool,
}

/// What we say first.
pub fn first_words() -> Vec<u8> {
  let number = |number: usize| u32::try_from(number).unwrap_or(u32::MAX);
  let settings = [
    (3_u16, number(MOST_STREAMS)),
    (4, number(STREAM_WINDOW)),
    (6, number(LARGEST_HEAD)),
    // WebSockets can be requests (RFC 8441).
    (8, 1),
  ];
  let mut words = frame::head(frame::SETTINGS, 0, 0, settings.len() * 6).to_vec();
  for (name, value) in settings {
    words.extend_from_slice(&name.to_be_bytes());
    words.extend_from_slice(&value.to_be_bytes());
  }
  words.extend_from_slice(&frame::head(frame::WINDOW, 0, 0, 4));
  let more = number(WINDOW - usize::try_from(FIRST_WINDOW).unwrap_or(0));
  words.extend_from_slice(&more.to_be_bytes());
  words
}

impl Reading {
  /// Since when we wait for the rest of a head.
  pub fn waits_since(&self) -> Option<Instant> {
    self.partial.as_ref().map(|partial| partial.since)
  }

  pub fn is_late(&self, now: Instant, limit: Duration) -> bool {
    let since = self.waits_since();
    since.is_some_and(|since| now.duration_since(since) >= limit)
  }

  /// Does what a frame says. `Err`: the client breaks the rules, and the connection has to end.
  pub fn take(&mut self, frame: &Frame<'_>, state: &mut State) -> Result<News, Code> {
    if !std::mem::replace(&mut self.has_begun, true)
      && (frame.kind != frame::SETTINGS || frame.has(LAST))
    {
      return Err(Code::Protocol);
    }
    if self.partial.is_some() && frame.kind != frame::CONTINUATION {
      return Err(Code::Protocol);
    }
    if std::mem::take(&mut state.was_useful) {
      self.useless = 0;
    }
    self.useless += 1;
    if self.useless > MOST_USELESS || state.given_up > MOST_GIVEN_UP {
      return Err(Code::Calm);
    }
    let mut news = News::default();
    match frame.kind {
      frame::DATA => self.data(frame, state)?,
      frame::HEADERS => news.request = self.headers(frame, state)?,
      frame::CONTINUATION => news.request = self.more_headers(frame, state)?,
      frame::PRIORITY => self.priority(frame, state)?,
      frame::RESET => self.reset(frame, state)?,
      frame::SETTINGS => settings(frame, state)?,
      frame::PUSH => return Err(Code::Protocol),
      frame::PING => news.has_heard_goodbye = ping(frame, state)?,
      frame::GOODBYE => {
        if frame.stream != 0 {
          return Err(Code::Protocol);
        }
        self.is_leaving = true;
      }
      frame::WINDOW => self.window(frame, state)?,
      _ => {}
    }
    Ok(news)
  }

  /// Whether nobody ever heard of this request.
  fn is_new(&self, id: u32) -> bool {
    id > self.last || id.is_multiple_of(2)
  }

  fn data(&mut self, frame: &Frame<'_>, state: &mut State) -> Result<(), Code> {
    let (id, all) = (frame.stream, frame.payload.len());
    if id == 0 || self.is_new(id) {
      return Err(Code::Protocol);
    }
    let data = frame.content()?;
    let room = state.room.checked_sub(all);
    state.room = room.ok_or(Code::FlowControl)?;
    let Some(line) = state.lines.get_mut(&id).filter(|line| !line.is_reset) else {
      state.used(all);
      return ended_before(id, state);
    };
    if line.is_whole {
      state.used(all);
      give_up(id, Code::StreamClosed, state);
      return Ok(());
    }
    let Some(room) = line.room.checked_sub(all) else {
      state.used(all);
      give_up(id, Code::FlowControl, state);
      return Ok(());
    };
    line.room = room;
    let is_last = frame.has(LAST);
    if let Some(missing) = &mut line.missing {
      let left = missing.checked_sub(data.len() as u64);
      match left {
        Some(left) if left == 0 || !is_last => *missing = left,
        _ => {
          state.used(all);
          give_up(id, Code::Protocol, state);
          return Ok(());
        }
      }
    }
    if !data.is_empty() {
      self.useless = 0;
    }
    line.is_whole = is_last;
    let mut unused = all - data.len();
    if line.is_ignored {
      unused = all;
    } else {
      line.inbox.extend_from_slice(data);
    }
    if let Some(reader) = line.reader.take() {
      reader.wake();
    }
    state.used_by(id, unused);
    Ok(())
  }

  fn headers(&mut self, frame: &Frame<'_>, state: &mut State) -> Result<Option<(u32, Head)>, Code> {
    let id = frame.stream;
    if id.is_multiple_of(2) {
      return Err(Code::Protocol);
    }
    let mut block = frame.content()?;
    if frame.has(WITH_PRIORITY) {
      let (priority, rest) = block.split_first_chunk::<5>().ok_or(Code::FrameSize)?;
      if frame::number(priority).is_some_and(|other| other & 0x7fff_ffff == id) {
        return Err(Code::Protocol);
      }
      block = rest;
    }
    let is_last = frame.has(LAST);
    if frame.has(WHOLE_HEAD) {
      return self.whole_head(id, block, is_last, state);
    }
    self.partial = Some(Partial {
      id,
      is_last,
      block: block.to_vec(),
      pieces: 0,
      since: Instant::now(),
    });
    Ok(None)
  }

  fn more_headers(
    &mut self,
    frame: &Frame<'_>,
    state: &mut State,
  ) -> Result<Option<(u32, Head)>, Code> {
    let partial = self.partial.as_mut().filter(|one| one.id == frame.stream);
    let partial = partial.ok_or(Code::Protocol)?;
    partial.pieces += 1;
    if partial.pieces > MOST_PIECES || partial.block.len() + frame.payload.len() > LARGEST_HEAD {
      return Err(Code::Calm);
    }
    partial.block.extend_from_slice(frame.payload);
    if !frame.has(WHOLE_HEAD) {
      return Ok(None);
    }
    let Some(whole) = self.partial.take() else {
      return Ok(None);
    };
    self.whole_head(whole.id, &whole.block, whole.is_last, state)
  }

  fn whole_head(
    &mut self,
    id: u32,
    block: &[u8],
    is_last: bool,
    state: &mut State,
  ) -> Result<Option<(u32, Head)>, Code> {
    let mut fields = Fields::new(LARGEST_HEAD);
    // Also if nobody wants it: the next one may need what is in it.
    let read = self.reader.read(block, &mut fields);
    read.map_err(|_| Code::Compression)?;
    if id <= self.last {
      return after_body(id, &fields, is_last, state).map(|()| None);
    }
    self.last = id;
    if self.is_closed {
      return Ok(None);
    }
    if state.lines.len() >= MOST_STREAMS {
      give_up(id, Code::Refused, state);
      return Ok(None);
    }
    let head = match Head::read(&fields) {
      Ok(head) if fields.is_too_long() => {
        state.open(id, head.length, is_last);
        // It costs more than a good one, and brings nobody anything.
        state.given_up += 1;
        let nothing = [("content-length", &b"0"[..])];
        let _ = state.head(id, 431, nothing.into_iter(), true);
        state.close(id, Code::Nothing);
        return Ok(None);
      }
      Ok(head) if !is_last || head.length.unwrap_or(0) == 0 => head,
      _ => {
        give_up(id, Code::Protocol, state);
        return Ok(None);
      }
    };
    self.useless = 0;
    state.open(id, head.length, is_last);
    Ok(Some((id, head)))
  }

  fn priority(&self, frame: &Frame<'_>, state: &mut State) -> Result<(), Code> {
    let id = frame.stream;
    if id == 0 {
      return Err(Code::Protocol);
    }
    // Nobody uses them any more (RFC 9113, section 5.3), but they still have to be right.
    let wrong = match frame::number(frame.payload) {
      _ if frame.payload.len() != 5 => Code::FrameSize,
      Some(other) if other & 0x7fff_ffff == id => Code::Protocol,
      _ => return Ok(()),
    };
    if self.is_new(id) {
      return Err(wrong);
    }
    give_up(id, wrong, state);
    Ok(())
  }

  fn reset(&self, frame: &Frame<'_>, state: &mut State) -> Result<(), Code> {
    if frame.stream == 0 || self.is_new(frame.stream) {
      return Err(Code::Protocol);
    }
    if frame.payload.len() != 4 {
      return Err(Code::FrameSize);
    }
    if let Some(line) = state.lines.get_mut(&frame.stream)
      && !line.is_reset
    {
      line.is_reset = true;
      line.wake();
      state.given_up += 1;
    }
    Ok(())
  }

  fn window(&self, frame: &Frame<'_>, state: &mut State) -> Result<(), Code> {
    let id = frame.stream;
    if frame.payload.len() != 4 {
      return Err(Code::FrameSize);
    }
    let more = frame::number(frame.payload).unwrap_or(0) & 0x7fff_ffff;
    if id == 0 {
      state.window += i64::from(more);
      if more == 0 {
        return Err(Code::Protocol);
      }
      if state.window > LARGEST_WINDOW {
        return Err(Code::FlowControl);
      }
      state.go_on();
      return Ok(());
    }
    if self.is_new(id) {
      return Err(Code::Protocol);
    }
    let Some(line) = state.lines.get_mut(&id).filter(|line| !line.is_reset) else {
      return Ok(());
    };
    line.window += i64::from(more);
    let is_too_much = line.window > LARGEST_WINDOW;
    if more == 0 {
      give_up(id, Code::Protocol, state);
    } else if is_too_much {
      give_up(id, Code::FlowControl, state);
    } else {
      state.go_on();
    }
    Ok(())
  }
}

/// Ends a request because of what its client did. That counts as if the client had given it up:
/// otherwise it could start as much work as it likes and have us stop it (CVE-2025-8671).
fn give_up(id: u32, code: Code, state: &mut State) {
  state.given_up += 1;
  state.reset(id, code);
}

/// Something came for a request that is over. If we ended it, the client may not know yet.
fn ended_before(id: u32, state: &State) -> Result<(), Code> {
  if state.has_ended(id) {
    Ok(())
  } else {
    Err(Code::StreamClosed)
  }
}

/// A head for a request that we know: the trailers after its body.
fn after_body(id: u32, fields: &Fields, is_last: bool, state: &mut State) -> Result<(), Code> {
  let Some(line) = state.lines.get_mut(&id).filter(|line| !line.is_reset) else {
    return ended_before(id, state);
  };
  if line.is_whole {
    return Err(Code::StreamClosed);
  }
  match trailers(fields) {
    Ok(trailers) if is_last && line.missing.unwrap_or(0) == 0 && !fields.is_too_long() => {
      line.is_whole = true;
      line.trailers = Some(trailers).filter(|trailers| !trailers.is_empty());
      if let Some(reader) = line.reader.take() {
        reader.wake();
      }
    }
    _ => give_up(id, Code::Protocol, state),
  }
  Ok(())
}

fn settings(frame: &Frame<'_>, state: &mut State) -> Result<(), Code> {
  if frame.stream != 0 {
    return Err(Code::Protocol);
  }
  let (all, rest) = frame.payload.as_chunks::<6>();
  if !rest.is_empty() || frame.has(LAST) && !all.is_empty() {
    return Err(Code::FrameSize);
  }
  if frame.has(LAST) {
    return Ok(());
  }
  for [n1, n2, v1, v2, v3, v4] in all {
    let value = u32::from_be_bytes([*v1, *v2, *v3, *v4]);
    match u16::from_be_bytes([*n1, *n2]) {
      1 => state.writer.limit(usize::try_from(value).unwrap_or(TABLE)),
      2 if value > 1 => return Err(Code::Protocol),
      4 => {
        let window = i64::from(value);
        if window > LARGEST_WINDOW {
          return Err(Code::FlowControl);
        }
        let more = window - state.first_window;
        state.first_window = window;
        for line in state.lines.values_mut() {
          line.window += more;
          if line.window > LARGEST_WINDOW {
            return Err(Code::FlowControl);
          }
        }
        state.go_on();
      }
      5 if !(16_384..=0xff_ffff).contains(&value) => return Err(Code::Protocol),
      _ => {}
    }
  }
  state.frame(frame::SETTINGS, LAST, 0, &[]);
  Ok(())
}

/// Whether it is the answer to our goodbye.
fn ping(frame: &Frame<'_>, state: &mut State) -> Result<bool, Code> {
  if frame.stream != 0 {
    return Err(Code::Protocol);
  }
  if frame.payload.len() != 8 {
    return Err(Code::FrameSize);
  }
  if frame.has(LAST) {
    return Ok(frame.payload == GOODBYE);
  }
  state.frame(frame::PING, LAST, 0, frame.payload);
  Ok(false)
}
