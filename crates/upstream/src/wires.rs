//! Open connections that whoever speaks HTTP/1 by itself takes and gives back. Each thread of the
//! gateway has its own ones, so nobody waits for anybody. A thread without any borrows one from
//! another thread before it opens a new one.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use limentin_base::Place;
use limentin_workers::Apart;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::sleep;

use crate::dial::{Dial, Purpose, Stream, To};
use crate::member::lock;
use crate::send::{SendError, Server};

const KEEP_UNUSED: Duration = Duration::from_secs(30);
const LOOK_FOR_OLD: Duration = Duration::from_secs(10);
/// For each server and thread.
const MOST_UNUSED: usize = 256;

type Unused = HashMap<Place, Vec<(Stream, Instant)>>;

/// The unused connections to the servers of one pool.
pub struct Wires {
  dial: Dial,
  /// One for each thread, and at least one.
  threads: Vec<Apart<Mutex<Unused>>>,
}

impl Wires {
  #[must_use]
  pub fn new(dial: Dial) -> Arc<Self> {
    let count = limentin_workers::count().max(1);
    let wires = Arc::new(Self {
      dial,
      threads: (0..count).map(|_| Apart::default()).collect(),
    });
    tokio::spawn(close_old_ones(Arc::downgrade(&wires)));
    wires
  }

  /// Our own ones.
  fn mine(&self) -> usize {
    limentin_workers::number().unwrap_or(0) % self.threads.len().max(1)
  }

  /// A connection that was used before and still seems to be open.
  #[must_use]
  pub fn take(&self, server: Place) -> Option<Stream> {
    let (mine, count) = (self.mine(), self.threads.len());
    let own = self.threads.get(mine)?;
    if let Some(stream) = take_from(own, server) {
      return Some(stream);
    }
    // What a thread knows about TLS can't move with a socket.
    if self.dial.tls.is_some() {
      return None;
    }
    let others = (1..count).filter_map(|step| self.threads.get((mine + step) % count));
    others
      .filter_map(|other| take_from(other, server))
      .find_map(move_here)
  }

  /// # Errors
  /// When the server can't be reached.
  pub async fn connect(&self, server: Server<'_>) -> Result<Stream, SendError> {
    let to = To {
      address: server.address,
      host: server.host,
      first: &[],
      purpose: Purpose::Requests,
      client: None,
    };
    let wire = self.dial.connect(to).await.map_err(SendError::Connect)?;
    Ok(wire.stream)
  }

  /// For the next one who asks. Nothing may be left to read on it.
  pub fn give_back(&self, server: Place, stream: Stream) {
    let Some(own) = self.threads.get(self.mine()) else {
      return;
    };
    let mut own = lock(own);
    let unused = own.entry(server).or_default();
    if unused.len() < MOST_UNUSED {
      unused.push((stream, Instant::now()));
    }
  }
}

/// The last one used is the least likely to be closed by the server.
fn take_from(unused: &Mutex<Unused>, server: Place) -> Option<Stream> {
  let mut unused = lock(unused);
  let unused = unused.get_mut(&server)?;
  while let Some((mut stream, since)) = unused.pop() {
    if since.elapsed() < KEEP_UNUSED && is_open(&mut stream) {
      return Some(stream);
    }
  }
  None
}

/// Between two requests a server says nothing, except that it closes the connection.
fn is_open(stream: &mut Stream) -> bool {
  let mut byte = [0];
  let mut byte = ReadBuf::new(&mut byte);
  let mut context = Context::from_waker(Waker::noop());
  matches!(
    Pin::new(stream).poll_read(&mut context, &mut byte),
    Poll::Pending
  )
}

/// A socket belongs to the thread that waits for it.
fn move_here(stream: Stream) -> Option<Stream> {
  match stream {
    Stream::Plain(stream) => {
      let stream = TcpStream::from_std(stream.into_std().ok()?).ok()?;
      Some(Stream::Plain(stream))
    }
    _ => None,
  }
}

async fn close_old_ones(wires: Weak<Wires>) {
  loop {
    sleep(LOOK_FOR_OLD).await;
    let Some(wires) = wires.upgrade() else {
      return;
    };
    for unused in &wires.threads {
      lock(unused).retain(|_, unused| {
        unused.retain(|(_, since)| since.elapsed() < KEEP_UNUSED);
        !unused.is_empty()
      });
    }
  }
}
