use std::error::Error;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, spawn_blocking};

use crate::Body;

type BoxError = Box<dyn Error + Send + Sync>;

/// How much of an answer the gateway keeps for a client that is slower than the backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Buffer {
  pub memory: usize,
  /// On top, in a file without a name in `folder`.
  pub disk: u64,
  pub folder: PathBuf,
}

/// Reads the body ahead, so that the backend is free again before a slow client has everything.
#[must_use]
pub fn buffer(body: Body, buffer: Buffer) -> Body {
  if body.is_end_stream() {
    return body;
  }
  let size = body.size_hint();
  let (sender, receiver) = unbounded_channel();
  tokio::spawn(fill(body, buffer, sender));
  Buffered {
    receiver,
    reading: None,
    ended: false,
    size,
  }
  .boxed_unsync()
}

enum Piece {
  Frame(Frame<Bytes>, Option<OwnedSemaphorePermit>),
  OnDisk(Arc<Spool>, u64, usize),
  Error(BoxError),
}

/// A file for what has no place in memory. It starts again from its beginning whenever all of it
/// was read.
struct Spool {
  file: File,
  used: Mutex<Used>,
}

#[derive(Default)]
struct Used {
  end: u64,
  waiting: usize,
}

impl Spool {
  /// A place in the file, unless it is full.
  fn reserve(&self, length: usize, most: u64) -> Option<u64> {
    let length = u64::try_from(length).ok()?;
    let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
    let start = if used.waiting == 0 { 0 } else { used.end };
    let end = start.checked_add(length).filter(|end| *end <= most)?;
    used.end = end;
    used.waiting += 1;
    Some(start)
  }

  fn read(&self, start: u64, length: usize) -> io::Result<Bytes> {
    let mut bytes = vec![0; length];
    self.file.read_exact_at(&mut bytes, start)?;
    let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
    used.waiting = used.waiting.saturating_sub(1);
    Ok(bytes.into())
  }
}

async fn fill(mut body: Body, buffer: Buffer, sender: UnboundedSender<Piece>) {
  let most = buffer.memory.clamp(1, Semaphore::MAX_PERMITS);
  let memory = Arc::new(Semaphore::new(most));
  let mut spool: Option<Arc<Spool>> = None;
  loop {
    let frame = tokio::select! {
      frame = body.frame() => frame,
      // The client is gone.
      () = sender.closed() => return,
    };
    let piece = match frame {
      None => return,
      Some(Err(error)) => Piece::Error(error),
      Some(Ok(frame)) => match frame.into_data() {
        Err(trailers) => Piece::Frame(trailers, None),
        Ok(data) => {
          let length = u32::try_from(data.len().min(most)).unwrap_or(u32::MAX);
          match Arc::clone(&memory).try_acquire_many_owned(length) {
            Ok(place) => Piece::Frame(Frame::data(data), Some(place)),
            Err(_) => match to_disk(&mut spool, &data, &buffer).await {
              Ok(Some(piece)) => piece,
              Ok(None) => tokio::select! {
                place = Arc::clone(&memory).acquire_many_owned(length) => {
                  Piece::Frame(Frame::data(data), place.ok())
                }
                () = sender.closed() => return,
              },
              Err(error) => Piece::Error(error.into()),
            },
          }
        }
      },
    };
    let is_over = matches!(piece, Piece::Error(_));
    if sender.send(piece).is_err() || is_over {
      return;
    }
  }
}

/// `None` when the file is full, or there is none.
async fn to_disk(
  spool: &mut Option<Arc<Spool>>,
  data: &Bytes,
  buffer: &Buffer,
) -> io::Result<Option<Piece>> {
  if buffer.disk == 0 {
    return Ok(None);
  }
  let known = match spool {
    Some(known) => Arc::clone(known),
    None => {
      let folder = buffer.folder.clone();
      let file = spawn_blocking(move || tempfile::tempfile_in(folder)).await??;
      let used = Mutex::default();
      Arc::clone(spool.insert(Arc::new(Spool { file, used })))
    }
  };
  let Some(start) = known.reserve(data.len(), buffer.disk) else {
    return Ok(None);
  };
  let (writer, bytes) = (Arc::clone(&known), data.clone());
  spawn_blocking(move || writer.file.write_all_at(&bytes, start)).await??;
  Ok(Some(Piece::OnDisk(known, start, data.len())))
}

struct Buffered {
  receiver: UnboundedReceiver<Piece>,
  reading: Option<JoinHandle<io::Result<Bytes>>>,
  ended: bool,
  size: SizeHint,
}

impl Buffered {
  fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    loop {
      if let Some(reading) = &mut self.reading {
        let bytes = ready!(Pin::new(reading).poll(cx));
        self.reading = None;
        return Poll::Ready(Some(Ok(Frame::data(bytes??))));
      }
      let piece = ready!(self.receiver.poll_recv(cx));
      match piece {
        None => return Poll::Ready(None),
        Some(Piece::Error(error)) => return Poll::Ready(Some(Err(error))),
        Some(Piece::Frame(frame, _place)) => return Poll::Ready(Some(Ok(frame))),
        Some(Piece::OnDisk(spool, start, length)) => {
          self.reading = Some(spawn_blocking(move || spool.read(start, length)));
        }
      }
    }
  }
}

impl HttpBody for Buffered {
  type Data = Bytes;
  type Error = BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
    let frame = ready!(self.poll(cx));
    match &frame {
      Some(Ok(frame)) => {
        let length = frame.data_ref().map_or(0, Bytes::len);
        let length = u64::try_from(length).unwrap_or(u64::MAX);
        let mut size = SizeHint::new();
        if let Some(upper) = self.size.upper() {
          size.set_upper(upper.saturating_sub(length));
        }
        size.set_lower(self.size.lower().saturating_sub(length));
        self.size = size;
      }
      _ => self.ended = true,
    }
    Poll::Ready(frame)
  }

  fn is_end_stream(&self) -> bool {
    self.ended
  }

  fn size_hint(&self) -> SizeHint {
    self.size
  }
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use http_body_util::channel::Channel;
  use tokio::time::timeout;

  use super::*;

  fn settings(memory: usize, disk: u64) -> Buffer {
    Buffer {
      memory,
      disk,
      folder: std::env::temp_dir(),
    }
  }

  /// Sends 100 pieces of 1000 bytes, and says how many went out while nobody was reading.
  async fn sent_early(memory: usize, disk: u64) -> usize {
    let (mut sender, body) = Channel::<Bytes, BoxError>::new(1);
    let mut slow = buffer(body.boxed_unsync(), settings(memory, disk));
    let mut early = 0;
    let piece = |number: usize| Bytes::from(vec![u8::try_from(number).unwrap_or(0); 1000]);
    for number in 0..100 {
      let send = sender.send_data(piece(number));
      if timeout(Duration::from_millis(100), send).await.is_err() {
        break;
      }
      early += 1;
    }
    let rest = tokio::spawn(async move {
      for number in early..100 {
        sender.send_data(piece(number)).await.expect("room");
      }
    });
    let mut all = Vec::new();
    while let Some(frame) = slow.frame().await {
      all.extend_from_slice(frame.expect("a frame").data_ref().expect("data"));
    }
    rest.await.expect("all sent");
    let wanted: Vec<u8> = (0..100).flat_map(|number| piece(number).to_vec()).collect();
    assert!(all == wanted, "{memory} {disk}: in order and complete");
    early
  }

  #[tokio::test]
  async fn keeps_as_much_as_it_may_and_in_order() {
    assert_eq!(sent_early(1_000_000, 0).await, 100);
    assert_eq!(sent_early(2_000, 1_000_000).await, 100);
    // A few more are on their way.
    assert!((10..15).contains(&sent_early(10_000, 0).await));
    assert!((15..20).contains(&sent_early(5_000, 10_000).await));
  }

  #[tokio::test]
  async fn stops_when_the_client_leaves() {
    let (mut sender, body) = Channel::<Bytes, BoxError>::new(1);
    drop(buffer(body.boxed_unsync(), settings(100, 0)));
    let end = async { while sender.send_data(Bytes::from_static(b"x")).await.is_ok() {} };
    timeout(Duration::from_secs(5), end).await.expect("it ends");
  }
}
