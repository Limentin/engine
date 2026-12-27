//! The body of an answer, which many clients can read while it still comes.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};

use bytes::{Bytes, BytesMut};
use http_body::{Body, Frame, SizeHint};
use limentin_request::Piece;
use tokio::sync::Notify;

/// Pieces that a client gets are never longer, so that a slow one doesn't hold much of them.
const LONGEST: u64 = 256 * 1024;
/// What is held of a body that turned out too long to keep.
const WINDOW: u64 = 1024 * 1024;

fn length(bytes: &Bytes) -> u64 {
  u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

#[derive(Debug, Default)]
pub struct Kept {
  state: Mutex<State>,
  /// For a body that nobody keeps: a reader went on, or away.
  moved: Notify,
}

#[derive(Debug, Default)]
struct State {
  /// Each with the place of its first byte.
  pieces: VecDeque<(u64, Bytes)>,
  /// So many bytes came.
  length: u64,
  end: Option<End>,
  /// Too long to be kept: what all have read goes.
  flows: bool,
  /// Where each reader is.
  readers: Vec<(u64, u64)>,
  next_reader: u64,
  waiting: Vec<Waker>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum End {
  Whole,
  BrokeOff,
}

impl State {
  fn wake(&mut self) {
    for waker in self.waiting.drain(..) {
      waker.wake();
    }
  }

  fn first(&self) -> u64 {
    self.pieces.front().map_or(self.length, |(start, _)| *start)
  }

  fn drop_what_was_read(&mut self) {
    let read = self.readers.iter().map(|(_, place)| *place).min();
    let read = read.unwrap_or(self.length);
    while let Some((start, bytes)) = self.pieces.front()
      && start + length(bytes) <= read
    {
      self.pieces.pop_front();
    }
  }
}

impl Kept {
  fn state(&self) -> MutexGuard<'_, State> {
    self.state.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// A body that is there already.
  pub fn whole(bytes: Bytes) -> Self {
    let kept = Self::default();
    {
      let mut state = kept.state();
      state.length = length(&bytes);
      state.pieces.push_back((0, bytes));
      state.end = Some(End::Whole);
    }
    kept
  }

  /// Adds what came. `false` when nobody needs any more.
  pub async fn push(&self, bytes: Bytes) -> bool {
    {
      let mut state = self.state();
      if bytes.is_empty() {
        return true;
      }
      let start = state.length;
      state.length += length(&bytes);
      state.pieces.push_back((start, bytes));
      state.wake();
    }
    loop {
      let moved = self.moved.notified();
      {
        let mut state = self.state();
        if !state.flows {
          return true;
        }
        if state.readers.is_empty() {
          return false;
        }
        state.drop_what_was_read();
        if state.length - state.first() <= WINDOW {
          return true;
        }
      }
      moved.await;
    }
  }

  /// From now on, nothing is kept that all readers have.
  pub fn flow(&self) {
    self.state().flows = true;
  }

  pub fn is_flowing(&self) -> bool {
    self.state().flows
  }

  pub fn finish(&self, is_whole: bool) {
    let mut state = self.state();
    state.end = Some(if is_whole { End::Whole } else { End::BrokeOff });
    if is_whole && !state.flows && !state.pieces.is_empty() {
      // Even a single piece often holds on to a much larger buffer: the one it was read into.
      let mut all = BytesMut::with_capacity(usize::try_from(state.length).unwrap_or(0));
      for (_, bytes) in state.pieces.drain(..) {
        all.extend_from_slice(&bytes);
      }
      state.pieces.push_back((0, all.freeze()));
    }
    state.wake();
  }

  /// Everything, once it is there.
  pub fn bytes(&self) -> Option<Bytes> {
    let state = self.state();
    if state.end != Some(End::Whole) || state.flows {
      return None;
    }
    let first = state.pieces.front();
    Some(first.map(|(_, bytes)| bytes.clone()).unwrap_or_default())
  }

  /// Reads these pieces, or everything if nobody knows how long it will be. `None` if the start is
  /// gone already.
  pub fn read(self: &Arc<Self>, pieces: Option<Vec<Piece>>) -> Option<Reader> {
    let mut state = self.state();
    let left = pieces.as_ref().map(|pieces| {
      let lengths = pieces.iter().map(|piece| match piece {
        Piece::Text(text) => u64::try_from(text.len()).unwrap_or(u64::MAX),
        Piece::Part(part) => part.end - part.start,
      });
      lengths.sum()
    });
    // Nobody keeps what was read, or the rest never came.
    if (state.flows && state.first() > 0) || state.end == Some(End::BrokeOff) {
      return None;
    }
    let id = state.next_reader;
    state.next_reader += 1;
    if state.end.is_none() {
      state.readers.push((id, 0));
    }
    let all = || vec![Piece::Part(0..u64::MAX)];
    Some(Reader {
      kept: Arc::clone(self),
      id,
      pieces: pieces.unwrap_or_else(all).into(),
      left,
    })
  }
}

/// One client that reads a body.
#[derive(Debug)]
pub struct Reader {
  kept: Arc<Kept>,
  id: u64,
  pieces: VecDeque<Piece>,
  left: Option<u64>,
}

impl Reader {
  fn next(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
    loop {
      let part = match self.pieces.front_mut() {
        None => return Poll::Ready(None),
        Some(Piece::Text(text)) => {
          let text = std::mem::take(text);
          self.pieces.pop_front();
          return Poll::Ready(Some(Ok(text.into())));
        }
        Some(Piece::Part(part)) => part,
      };
      if part.is_empty() {
        self.pieces.pop_front();
        continue;
      }
      let mut state = self.kept.state();
      if part.start < state.length {
        let next = state
          .pieces
          .partition_point(|(start, _)| *start <= part.start);
        let piece = next.checked_sub(1).and_then(|at| state.pieces.get(at));
        let bytes = piece.and_then(|(start, bytes)| {
          let from = usize::try_from(part.start - start).ok()?;
          let most = usize::try_from(LONGEST.min(part.end - part.start)).ok()?;
          let to = bytes.len().min(from.saturating_add(most));
          (from < to).then(|| bytes.slice(from..to))
        });
        let Some(bytes) = bytes else {
          // Only if a reader begins behind another one, which nobody does.
          return Poll::Ready(Some(Err(io::ErrorKind::NotFound.into())));
        };
        part.start += length(&bytes);
        let place = part.start;
        if let Some(reader) = state.readers.iter_mut().find(|(id, _)| *id == self.id) {
          reader.1 = place;
        }
        if state.flows {
          self.kept.moved.notify_one();
        }
        return Poll::Ready(Some(Ok(bytes)));
      }
      match state.end {
        None => {
          if !state.waiting.iter().any(|one| one.will_wake(cx.waker())) {
            state.waiting.push(cx.waker().clone());
          }
          return Poll::Pending;
        }
        // Nobody knew the length.
        Some(End::Whole) if self.left.is_none() => {}
        Some(_) => return Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into()))),
      }
      drop(state);
      self.pieces.pop_front();
    }
  }
}

impl Drop for Reader {
  fn drop(&mut self) {
    let mut state = self.kept.state();
    state.readers.retain(|(id, _)| *id != self.id);
    if state.flows {
      self.kept.moved.notify_one();
    }
  }
}

impl Body for Reader {
  type Data = Bytes;
  type Error = io::Error;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
    let next = ready!(self.next(cx));
    match &next {
      Some(Ok(bytes)) => self.left = self.left.map(|left| left.saturating_sub(length(bytes))),
      Some(Err(_)) => self.pieces.clear(),
      None => {}
    }
    Poll::Ready(next.map(|bytes| bytes.map(Frame::data)))
  }

  fn is_end_stream(&self) -> bool {
    self.pieces.is_empty() || self.left == Some(0)
  }

  fn size_hint(&self) -> SizeHint {
    self.left.map_or_else(SizeHint::new, SizeHint::with_exact)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn a_small_body_lets_go_of_the_buffer_it_came_in() {
    let read = Bytes::from(vec![b'a'; 8192]);
    let kept = Kept::default();
    assert!(kept.push(read.slice(10..20)).await);
    kept.finish(true);
    assert_eq!(kept.bytes().as_deref(), Some([b'a'; 10].as_slice()));
    assert!(read.is_unique(), "something still holds the whole buffer");
  }
}
