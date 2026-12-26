use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use limentin_request::Piece;
use tokio::task::{JoinHandle, spawn_blocking};

/// So much of a file is read at once. The thread that opens a file also reads one up to this.
const CHUNK: u64 = 256 * 1024;

/// The body of an answer: parts of a file, read as the client takes them, and what stands between.
#[derive(Debug, Default)]
pub struct FileBody {
  file: Option<Arc<File>>,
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

fn read(file: &File, part: &Range<u64>) -> io::Result<Bytes> {
  let length = usize::try_from(part.end - part.start).map_err(io::Error::other)?;
  let mut bytes = vec![0; length];
  // An error too if the file has become shorter. The client then sees that something is missing.
  file.read_exact_at(&mut bytes, part.start)?;
  Ok(bytes.into())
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

  /// It may read at once, so a thread for that has to call it.
  pub fn of_file(file: File, pieces: Vec<Piece>) -> io::Result<Self> {
    let mut body = Self::default();
    for piece in pieces {
      let ready = match piece {
        Piece::Text(text) => Ready::Bytes(text.into()),
        Piece::Part(part) if part.is_empty() => continue,
        Piece::Part(part) if part.end - part.start <= CHUNK => Ready::Bytes(read(&file, &part)?),
        Piece::Part(part) => Ready::Part(part),
      };
      body.left += match &ready {
        Ready::Bytes(bytes) => length(bytes),
        Ready::Part(part) => part.end - part.start,
      };
      body.pieces.push_back(ready);
    }
    body.file = Some(Arc::new(file));
    Ok(body)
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
      let end = part.end.min(part.start + CHUNK);
      if end < part.end {
        self.pieces.push_front(Ready::Part(end..part.end));
      }
      if let Some(file) = self.file.clone() {
        self.reading = Some(spawn_blocking(move || read(&file, &(part.start..end))));
      }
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
