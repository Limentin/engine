use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use limentin_request::Piece;
use tokio::task::{JoinHandle, spawn_blocking};

use crate::page::{Now, OpenFile};

/// So much of a file is read at once.
const CHUNK: u64 = 256 * 1024;

/// The body of an answer: parts of a file, read as the client takes them, and what stands between.
#[derive(Debug, Default)]
pub struct FileBody {
  file: Option<Arc<OpenFile>>,
  pieces: VecDeque<Ready>,
  reading: Option<JoinHandle<io::Result<Bytes>>>,
  left: u64,
}

#[derive(Debug)]
enum Ready {
  Bytes(Bytes),
  Part(Range<u64>),
}

fn length(bytes: &Bytes) -> u64 {
  u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

/// Reads a part if nobody has to wait for the disk.
fn read_now(file: &OpenFile, part: &Range<u64>) -> io::Result<Option<Bytes>> {
  if let Some(bytes) = file.in_memory(part) {
    return Ok(Some(bytes));
  }
  let length = usize::try_from(part.end - part.start).map_err(io::Error::other)?;
  let mut bytes = vec![0; length];
  Ok(match file.read_now(part.start, &mut bytes)? {
    Now::Read(count) => {
      bytes.truncate(count);
      Some(bytes.into())
    }
    Now::HasToWait => None,
  })
}

impl FileBody {
  #[must_use]
  pub fn of_bytes(bytes: impl Into<Bytes>) -> Self {
    let bytes = bytes.into();
    Self {
      left: length(&bytes),
      pieces: VecDeque::from([Ready::Bytes(bytes)]),
      ..Self::default()
    }
  }

  /// Only says how long it would be.
  #[must_use]
  pub fn unread(length: u64) -> Self {
    Self {
      left: length,
      ..Self::default()
    }
  }

  #[must_use]
  pub fn of_file(file: Arc<OpenFile>, pieces: Vec<Piece>) -> Self {
    let mut body = Self::default();
    for piece in pieces {
      let ready = match piece {
        Piece::Text(text) => Ready::Bytes(text.into()),
        Piece::Part(part) if part.is_empty() => continue,
        Piece::Part(part) => Ready::Part(part),
      };
      body.left += match &ready {
        Ready::Bytes(bytes) => length(bytes),
        Ready::Part(part) => part.end - part.start,
      };
      body.pieces.push_back(ready);
    }
    body.file = Some(file);
    body
  }

  fn next(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
    loop {
      if let Some(reading) = &mut self.reading {
        let read = ready!(Pin::new(reading).poll(cx));
        self.reading = None;
        return Poll::Ready(Some(read.unwrap_or_else(|error| Err(error.into()))));
      }
      let part = match self.pieces.pop_front() {
        None => return Poll::Ready(None),
        Some(Ready::Bytes(bytes)) => return Poll::Ready(Some(Ok(bytes))),
        Some(Ready::Part(part)) => part,
      };
      let Some(file) = self.file.clone() else {
        continue;
      };
      let end = part.end.min(part.start + CHUNK);
      let wanted = part.start..end;
      let read = match read_now(&file, &wanted) {
        Ok(Some(bytes)) => {
          let next = wanted.start + length(&bytes);
          (next, Some(Ok(bytes)))
        }
        Ok(None) => (end, None),
        Err(error) => return Poll::Ready(Some(Err(error))),
      };
      if read.0 < part.end {
        self.pieces.push_front(Ready::Part(read.0..part.end));
      }
      if read.1.is_some() {
        return Poll::Ready(read.1);
      }
      self.reading = Some(spawn_blocking(move || file.read(&wanted)));
    }
  }
}

impl Body for FileBody {
  type Data = Bytes;
  type Error = io::Error;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
    let next = ready!(self.next(cx));
    match &next {
      Some(Ok(bytes)) => self.left = self.left.saturating_sub(length(bytes)),
      Some(Err(_)) => self.pieces.clear(),
      None => {}
    }
    Poll::Ready(next.map(|bytes| bytes.map(Frame::data)))
  }

  fn is_end_stream(&self) -> bool {
    self.pieces.is_empty() && self.reading.is_none()
  }

  fn size_hint(&self) -> SizeHint {
    SizeHint::with_exact(self.left)
  }
}
