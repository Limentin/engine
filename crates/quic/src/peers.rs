use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use http::{Request, Response};
use limentin_base::{Level, log};
use limentin_tls::BackendTls;
use tokio::sync::watch;
use tokio::time::timeout;

use crate::body::Body;
use crate::client::{CallError, Peer, Way};

/// Requests at the same time on one connection, before another one is opened.
const MOST_REQUESTS: usize = 100;
/// How long requests wait for the first connection before they go over TCP. The attempt goes on.
const HEAD_START: Duration = Duration::from_millis(300);
/// How long a server without an answer over UDP is left alone. It doubles with each failure.
const PAUSE: Duration = Duration::from_secs(10);
const LONGEST_PAUSE: Duration = Duration::from_secs(300);
/// New connections that one request waits for.
const MOST_LOOKS: usize = 4;

const TOO_LATE: &str = "no HTTP/3 connection in time";

type Open = Box<dyn Fn(SocketAddr) -> io::Result<UdpSocket> + Send + Sync>;

/// The HTTP/3 connections to the servers of one pool.
pub struct Peers(Arc<Inner>);

struct Inner {
  open: Open,
  tls: Arc<BackendTls>,
  timeout: Duration,
  /// Whether requests can also go over TCP.
  has_other_way: bool,
  servers: Mutex<HashMap<SocketAddr, Server>>,
  counts: Counts,
}

/// Since the start.
#[derive(Default)]
struct Counts {
  requests: AtomicU64,
  fallbacks: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerNumbers {
  pub connections: usize,
  pub requests: u64,
  /// Requests that went over TCP because there was no connection.
  pub fallbacks: u64,
}

#[derive(Default)]
struct Server {
  peers: Vec<Pooled>,
  /// Changes when the attempt is over.
  connecting: Option<watch::Receiver<()>>,
  /// Somebody has waited for this attempt long enough.
  is_slow: bool,
  failures: u32,
  /// Until then nobody tries again.
  paused_until: Option<Instant>,
  last_error: String,
}

struct Pooled {
  peer: Peer,
  active: Arc<AtomicUsize>,
}

/// One request on a connection.
struct Place(Arc<AtomicUsize>);

impl Place {
  fn enter(active: &Arc<AtomicUsize>) -> Self {
    active.fetch_add(1, Ordering::Relaxed);
    Self(Arc::clone(active))
  }
}

impl Drop for Place {
  fn drop(&mut self) {
    self.0.fetch_sub(1, Ordering::Relaxed);
  }
}

/// A connection for one request.
pub struct Lease {
  peer: Peer,
  place: Place,
  is_new: bool,
}

impl Lease {
  /// Whether the server was reached just now. An old connection may have died in the meantime.
  #[must_use]
  pub fn is_new(&self) -> bool {
    self.is_new
  }

  /// # Errors
  /// Says why there is no answer.
  pub async fn send(self, request: Request<Body>) -> Result<Response<Body>, CallError> {
    self.peer.clone().send(request, self.place).await
  }
}

enum Look {
  Found(Lease),
  Wait(watch::Receiver<()>),
  Nothing(String),
}

impl Peers {
  /// `open` makes a socket that can send to an address. With `has_other_way`, nobody waits long
  /// for a server that may not be reachable over UDP.
  #[must_use]
  pub fn new(
    open: impl Fn(SocketAddr) -> io::Result<UdpSocket> + Send + Sync + 'static,
    tls: Arc<BackendTls>,
    timeout: Duration,
    has_other_way: bool,
  ) -> Self {
    Self(Arc::new(Inner {
      open: Box::new(open),
      tls,
      timeout,
      has_other_way,
      servers: Mutex::default(),
      counts: Counts::default(),
    }))
  }

  /// A connection to a server, by its address and the name in the config.
  ///
  /// # Errors
  /// Says why there is none. Then the request goes over TCP, if it may.
  pub async fn take(&self, address: SocketAddr, host: &str) -> Result<Lease, String> {
    let result = self.find(address, host).await;
    let counts = &self.0.counts;
    match &result {
      Ok(_) => counts.requests.fetch_add(1, Ordering::Relaxed),
      Err(_) => counts.fallbacks.fetch_add(1, Ordering::Relaxed),
    };
    result
  }

  async fn find(&self, address: SocketAddr, host: &str) -> Result<Lease, String> {
    let patience = if self.0.has_other_way {
      HEAD_START
    } else {
      self.0.timeout + HEAD_START
    };
    let mut is_new = false;
    for _ in 0..MOST_LOOKS {
      match self.look(address, host, is_new) {
        Look::Found(lease) => return Ok(lease),
        Look::Nothing(reason) => return Err(reason),
        Look::Wait(mut done) => {
          let is_late = timeout(patience, done.changed()).await.is_err();
          is_new = true;
          if let Some(server) = self.0.lock().get_mut(&address) {
            server.is_slow |= is_late;
            if server.failures > 0 && !is_late {
              return Err(server.last_error.clone());
            }
          }
          if is_late {
            return Err(TOO_LATE.to_owned());
          }
        }
      }
    }
    Err("all HTTP/3 connections are full".to_owned())
  }

  fn look(&self, address: SocketAddr, host: &str, is_new: bool) -> Look {
    let mut servers = self.0.lock();
    let server = servers.entry(address).or_default();
    server.peers.retain(|pooled| pooled.peer.is_usable());
    let count = |pooled: &&Pooled| pooled.active.load(Ordering::Relaxed);
    if let Some(pooled) = server.peers.iter().min_by_key(count)
      && count(&pooled) < MOST_REQUESTS
    {
      return Look::Found(Lease {
        peer: pooled.peer.clone(),
        place: Place::enter(&pooled.active),
        is_new,
      });
    }
    if let Some(done) = &server.connecting {
      // Whoever waited for a server that failed before would wait again and again.
      if self.0.has_other_way && (server.failures > 0 || server.is_slow) {
        return Look::Nothing(TOO_LATE.to_owned());
      }
      return Look::Wait(done.clone());
    }
    if self.0.has_other_way && server.is_paused() {
      return Look::Nothing(server.last_error.clone());
    }
    let (tell, done) = watch::channel(());
    server.connecting = Some(done.clone());
    let had_failed = server.failures > 0;
    drop(servers);
    tokio::spawn(connect(Arc::clone(&self.0), address, host.to_owned(), tell));
    if self.0.has_other_way && had_failed {
      return Look::Nothing("trying HTTP/3 again".to_owned());
    }
    Look::Wait(done)
  }

  /// A connection for one `WebTransport` session.
  ///
  /// # Errors
  /// Says why there is none.
  pub async fn connect_for_session(&self, address: SocketAddr, host: &str) -> Result<Peer, String> {
    self.0.connect(address, host, true).await
  }

  /// A connection for a health check. It is soon clear when the server has to be asked over TCP.
  ///
  /// # Errors
  /// Says why there is none.
  pub async fn connect_to_check(&self, address: SocketAddr, host: &str) -> Result<Peer, String> {
    if !self.0.has_other_way {
      return self.0.connect(address, host, false).await;
    }
    if let Some(server) = self.0.lock().get(&address)
      && server.is_paused()
    {
      return Err(server.last_error.clone());
    }
    let result = timeout(HEAD_START, self.0.connect(address, host, false)).await;
    let result = result.unwrap_or_else(|_| Err(TOO_LATE.to_owned()));
    let mut servers = self.0.lock();
    let server = servers.entry(address).or_default();
    server.learn(result.as_ref().err(), host, address, true);
    result
  }

  #[must_use]
  pub fn numbers(&self) -> PeerNumbers {
    let servers = self.0.lock();
    let open = servers.values().flat_map(|server| &server.peers);
    PeerNumbers {
      connections: open.filter(|pooled| pooled.peer.is_usable()).count(),
      requests: self.0.counts.requests.load(Ordering::Relaxed),
      fallbacks: self.0.counts.fallbacks.load(Ordering::Relaxed),
    }
  }
}

impl Inner {
  fn lock(&self) -> MutexGuard<'_, HashMap<SocketAddr, Server>> {
    self.servers.lock().unwrap_or_else(PoisonError::into_inner)
  }

  async fn connect(
    &self,
    address: SocketAddr,
    host: &str,
    webtransport: bool,
  ) -> Result<Peer, String> {
    let way = Way {
      socket: (self.open)(address).map_err(|error| error.to_string())?,
      address,
      name: self.tls.name(host)?,
      tls: Arc::clone(self.tls.http3()),
      webtransport,
    };
    let connecting = timeout(self.timeout, Peer::connect(way)).await;
    let peer = connecting.map_err(|_| TOO_LATE.to_owned())??;
    self.tls.counts.add_one(peer.is_post_quantum());
    Ok(peer)
  }
}

async fn connect(inner: Arc<Inner>, address: SocketAddr, host: String, _done: watch::Sender<()>) {
  let result = inner.connect(address, &host, false).await;
  let mut servers = inner.lock();
  let server = servers.entry(address).or_default();
  server.connecting = None;
  server.is_slow = false;
  server.learn(result.as_ref().err(), &host, address, inner.has_other_way);
  if let Ok(peer) = result {
    server.peers.push(Pooled {
      peer,
      active: Arc::default(),
    });
  }
}

impl Server {
  /// What the last attempt to connect says about the next ones.
  fn learn(&mut self, error: Option<&String>, host: &str, address: SocketAddr, tell: bool) {
    let Some(reason) = error else {
      if self.failures > 0 && tell {
        log(&format!("{host} ({address}): HTTP/3 works again"));
      }
      self.failures = 0;
      self.paused_until = None;
      return;
    };
    if self.failures == 0 && tell {
      Level::Warning.log(&format!(
        "{host} ({address}): no HTTP/3, so requests go over TCP: {reason}"
      ));
    }
    self.paused_until = Some(Instant::now() + pause(self.failures));
    self.failures = self.failures.saturating_add(1);
    self.last_error.clone_from(reason);
  }

  fn is_paused(&self) -> bool {
    self.paused_until.is_some_and(|end| Instant::now() < end)
  }
}

/// After so many failures before this one.
fn pause(failures: u32) -> Duration {
  let factor = 2_u32.saturating_pow(failures);
  PAUSE.saturating_mul(factor).min(LONGEST_PAUSE)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_silent_server_is_asked_less_and_less_often() {
    let seconds = |failures| pause(failures).as_secs();
    assert_eq!([0, 1, 2, 4].map(seconds), [10, 20, 40, 160]);
    assert_eq!([5, 40, u32::MAX].map(seconds), [300; 3]);
  }
}
