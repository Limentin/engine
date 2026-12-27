//! The lane for ordinary requests with a short body, for servers that speak HTTP/1.
//! Most requests are like that, and here one costs less than half of what it costs elsewhere
//! (`bench/README.md`). One task does everything for a connection, on one thread, and what goes
//! through stays the bytes that it was.
//!
//! The lane can do little: [`Plan`] and [`head`] say what. Everything else leaves it before anything
//! has happened to it, together with its connection, and `proxy` goes on with it.

mod again;
mod answer;
mod ask;
mod chunks;
mod disk;
mod facts;
mod head;
mod io;
mod plan;
mod relay;
mod rules;
#[cfg(fuzzing)]
pub mod trial;
mod visit;
mod way;

use std::borrow::Cow;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::{Pin, pin};
use std::sync::{Arc, PoisonError, RwLock};
use std::task::Poll;
use std::time::Duration;

use http::HeaderValue;
use limentin_base::Name;
use limentin_client::TlsFacts;
use limentin_config::{Config, Field};
use limentin_files::Folder;
use limentin_limits::{Limiters, caps};
use limentin_observe::{Logs, Requests};
use limentin_upstream::{Pool, Wires};
use limentin_workers::{Apart, Buffer, Each};
use tokio::io::{AsyncRead, AsyncWrite};

pub use again::Again;
pub use facts::Known;
pub use plan::Plan;

use io::{Clock, after, poll_read};
use visit::Step;
pub use visit::pass_one;
use way::Alone;

/// How long a client that sends its body slowly may stay. Then somebody else goes on, who passes on
/// what is there.
const BODY_TIMEOUT: Duration = Duration::from_secs(1);
/// To say goodbye.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// The gateway, as far as the lane needs it.
pub trait House: Send + Sync {
  /// What counts now. A request keeps it until it is over.
  fn rooms(&self) -> Arc<Now>;
  /// Whether the whole gateway is about to stop.
  fn is_leaving(&self) -> bool;
}

/// Each thread has its own one, because every request counts itself in and out here.
pub type Now = Apart<Arc<dyn Rooms>>;

/// Where a gateway keeps [`Now`].
pub struct Latest(Each<RwLock<Arc<Now>>>);

impl Latest {
  pub fn new(rooms: &Arc<impl Rooms + 'static>) -> Self {
    Self(Each::new(|| RwLock::new(now(rooms))))
  }

  pub fn set(&self, rooms: &Arc<impl Rooms + 'static>) {
    for one in self.0.all() {
      *one.write().unwrap_or_else(PoisonError::into_inner) = now(rooms);
    }
  }

  #[must_use]
  pub fn get(&self) -> Arc<Now> {
    let mine = self.0.mine().read();
    Arc::clone(&mine.unwrap_or_else(PoisonError::into_inner))
  }
}

fn now(rooms: &Arc<impl Rooms + 'static>) -> Arc<Now> {
  let rooms = Arc::clone(rooms);
  Arc::new(Apart(rooms))
}

/// A config and what was made from it.
pub trait Rooms: Send + Sync {
  fn config(&self) -> &Config;
  fn plan(&self) -> &Plan;
  /// Whether somebody wants to see whole requests, or this address is for something else.
  fn is_closed(&self, address: SocketAddr) -> bool;
  fn pool(&self, name: &Name) -> Option<(&Pool, &Arc<Wires>)>;
  /// A folder that a route serves.
  fn folder(&self, path: &Path) -> Option<&Arc<Folder>>;
  fn counters(&self, server: &Name) -> Option<&Arc<caps::Counters>>;
  fn numbers(&self, server: &Name) -> Option<&Requests>;
  fn limiters(&self) -> &Limiters;
  fn logs(&self) -> &Logs;
  /// Adds one to a counter of the config.
  fn count(&self, counter: &Name, facts: &Known<'_>);
  /// What isn't about the request itself, such as a table.
  fn look_up<'a>(&'a self, field: &Field, facts: &Known<'_>) -> Option<Cow<'a, str>>;
}

/// The two ends of a client connection.
pub struct Between<'a> {
  /// The address in the config, which finds the virtual servers.
  pub listen: SocketAddr,
  /// What the client connected to.
  pub local: SocketAddr,
  /// An IPv4 client of an IPv6 socket is an IPv4 client.
  pub client: SocketAddr,
  /// Its address alone.
  pub client_text: String,
  pub private_link: Option<&'a str>,
  pub tls: Option<&'a TlsFacts>,
  /// Tells the client that it can use HTTP/3.
  pub alt_svc: Option<&'a HeaderValue>,
}

/// How long to wait for a client.
#[derive(Clone, Copy)]
pub struct Limits {
  /// For the head of a request, also of the next one.
  pub head: Duration,
  /// For one more request once the connection has to end. Its answer says so.
  pub last_request: Duration,
}

/// What became of a connection.
pub enum Outcome<S> {
  Over,
  /// A request that isn't for the lane, with all that the client has sent of it.
  Unusual(Again<S>),
}

/// The client while one of its requests is on the way.
struct Client<'a, W> {
  way: W,
  clock: &'a mut Clock,
}

enum Heard {
  Came(std::io::Result<usize>),
  HasToLeave,
}

/// Answers the requests of a connection for as long as they are ordinary. Once `leave` is done, the
/// connection ends soon.
pub async fn serve<S>(
  mut stream: S,
  house: &dyn House,
  between: &Between<'_>,
  limits: Limits,
  leave: impl Future<Output = ()>,
) -> Outcome<S>
where
  S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
  let mut leave = pin!(leave);
  let (mut buffer, mut clock, mut early) = (Buffer::default(), Clock::default(), Vec::new());
  let mut is_ending = false;
  loop {
    let mut end = None;
    let (mut wanted, mut is_body) = (1, false);
    // Until the whole request is there.
    loop {
      if buffer.bytes().len() >= wanted {
        let is_last = is_ending || house.is_leaving();
        let way = Alone {
          stream: &mut stream,
          early: &mut early,
          is_watched: true,
          is_last,
          is_chunked: false,
        };
        // A connection that only waits is much smaller without it.
        let step = Box::pin(visit::pass(way, &mut clock, buffer.bytes(), house, between)).await;
        match step {
          Step::Head => {
            if buffer.bytes().len() >= head::LARGEST_HEAD {
              return unusual(stream, buffer);
            }
            wanted = buffer.bytes().len() + 1;
          }
          Step::Body(size) => {
            (wanted, is_body) = (size, true);
            end = Some(after(BODY_TIMEOUT));
          }
          Step::Unusual => return unusual(stream, buffer),
          Step::Next(size) => {
            buffer.used(size);
            break;
          }
          Step::Close => {
            let close = clock.within(CLOSE_TIMEOUT, |cx| Pin::new(&mut stream).poll_shutdown(cx));
            let _ = close.await;
            return Outcome::Over;
          }
          Step::Broken => return Outcome::Over,
        }
      }
      if !buffer.is_empty() {
        let is_full = buffer.is_full();
        let size = buffer.bytes().len();
        buffer.make_room(wanted.max(if is_full { size * 2 } else { 0 }));
      }
      let until = *end.get_or_insert_with(|| after(limits.head));
      let hear = clock.until(until, |cx| {
        if let Poll::Ready(result) = poll_read(&mut stream, cx, &mut buffer) {
          return Poll::Ready(Heard::Came(result));
        }
        if !is_ending && leave.as_mut().poll(cx).is_ready() {
          return Poll::Ready(Heard::HasToLeave);
        }
        Poll::Pending
      });
      match hear.await {
        Some(Heard::Came(Ok(1..))) => {}
        Some(Heard::HasToLeave) => {
          is_ending = true;
          end = Some(until.min(after(limits.last_request)));
        }
        None if is_body => return unusual(stream, buffer),
        _ => return Outcome::Over,
      }
    }
    if !early.is_empty() {
      buffer.add(&early);
      early.clear();
    }
  }
}

fn unusual<S>(stream: S, buffer: Buffer) -> Outcome<S> {
  Outcome::Unusual(Again::new(buffer.bytes().to_vec(), stream))
}
