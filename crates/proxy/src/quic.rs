//! HTTP/3. The same addresses, requests, rules and limits as over TCP.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use http::{HeaderValue, Request};
use limentin_base::QuietLog;
use limentin_calls::Gate;
use limentin_client::is_trusted;
use limentin_config::{Config, Http3, Listener, Protocol, ServerId, is_behind};
use limentin_quic::{Connection, Endpoint, Facts, Knock, Numbers, Terms, WantsWebSocket};
use limentin_tls::Identity;
use tokio::sync::{OwnedSemaphorePermit, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::interval;

use crate::forward::{Ends, TlsFacts, certificate_header};
use crate::gateway::Gateway;
use crate::listen::{Held, respond};

/// With so many open handshakes, every new client has to show its address first. An attacker who
/// invents addresses doesn't get further than that.
const MANY_HANDSHAKES: usize = 100;
/// How often the numbers of an open connection reach the metrics.
const TELL_EVERY: Duration = Duration::from_secs(10);

/// What isn't QUIC on a UDP address, and a way to answer it.
pub struct Beside {
  pub gate: Arc<Gate>,
  pub socket: std::net::UdpSocket,
}

/// An open UDP address with the task that accepts its connections.
pub struct Running {
  pub local: SocketAddr,
  pub server_id: Option<ServerId>,
  /// For calls on the same port.
  pub beside: Beside,
  stop: oneshot::Sender<()>,
  task: JoinHandle<()>,
}

impl Running {
  pub fn start(
    address: SocketAddr,
    endpoint: Endpoint,
    beside: Beside,
    gateway: Arc<Gateway>,
  ) -> io::Result<Self> {
    let local = endpoint.local_addr()?;
    let server_id = gateway.snapshot().config.quic.server_id.clone();
    let (stop, stopped) = oneshot::channel();
    let endpoint = Arc::new(endpoint);
    let task = tokio::spawn(run(endpoint, address, local.port(), gateway, stopped));
    Ok(Self {
      local,
      server_id,
      beside,
      stop,
      task,
    })
  }

  /// Turns new clients away, and lets every open request finish. The task ends after the last one.
  pub fn stop(self) -> JoinHandle<()> {
    let _ = self.stop.send(());
    self.task
  }
}

/// The addresses that need a socket for HTTP/3.
pub fn to_open(config: &Config) -> Vec<Listener> {
  let all = || {
    config
      .listeners
      .iter()
      .filter(|one| one.http3 != Http3::Off)
  };
  let needs_one = |one: &&Listener| !is_behind(one.address, all().map(|one| one.address));
  all().filter(needs_one).cloned().collect()
}

/// What tells the clients of each address that they can use HTTP/3 (RFC 7838).
pub fn announcements(
  config: &Config,
  open: &HashMap<SocketAddr, Running>,
) -> HashMap<SocketAddr, HeaderValue> {
  let all = config
    .listeners
    .iter()
    .filter(|one| one.http3 != Http3::Off);
  let announce = |one: &Listener| {
    let running = open.iter().find(|(address, _)| {
      **address == one.address || is_behind(one.address, std::iter::once(**address))
    })?;
    let port = one.http3_port.unwrap_or(running.1.local.port());
    let value = HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400")).ok()?;
    Some((one.address, value))
  };
  all.filter_map(announce).collect()
}

/// What all HTTP/3 connections did since the start.
#[derive(Default)]
pub struct Counts {
  pub active: AtomicU64,
  pub connections: AtomicU64,
  /// Because of a limit.
  pub refused: AtomicU64,
  /// Those that had to show their address first.
  pub checked: AtomicU64,
  /// Requests that came with the first packet.
  pub early_requests: AtomicU64,
  /// Changes to another network.
  pub moves: AtomicU64,
  pub sent_packets: AtomicU64,
  pub lost_packets: AtomicU64,
}

fn count(number: &AtomicU64) {
  number.fetch_add(1, Ordering::Relaxed);
}

/// How many connections each client has.
#[derive(Default)]
struct Clients(Mutex<HashMap<IpAddr, usize>>);

/// One connection of a client. Dropping it ends it.
struct Counted {
  clients: Arc<Clients>,
  client: IpAddr,
}

impl Clients {
  fn number(&self, client: IpAddr) -> usize {
    let clients = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    clients.get(&network(client)).copied().unwrap_or(0)
  }

  fn enter(self: &Arc<Self>, client: IpAddr) -> Counted {
    let client = network(client);
    let mut clients = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    *clients.entry(client).or_default() += 1;
    Counted {
      clients: Arc::clone(self),
      client,
    }
  }
}

impl Drop for Counted {
  fn drop(&mut self) {
    let mut clients = self
      .clients
      .0
      .lock()
      .unwrap_or_else(PoisonError::into_inner);
    if let Some(number) = clients.get_mut(&self.client) {
      *number -= 1;
      if *number == 0 {
        clients.remove(&self.client);
      }
    }
  }
}

/// With IPv6, one client usually has a whole /64.
fn network(client: IpAddr) -> IpAddr {
  match client.to_canonical() {
    IpAddr::V4(client) => client.into(),
    IpAddr::V6(client) => Ipv6Addr::from_bits(client.to_bits() >> 64 << 64).into(),
  }
}

/// What a client that wants a connection gets.
#[derive(Debug, Eq, PartialEq)]
enum Verdict {
  Welcome,
  /// It has to show that its address is its own.
  CheckAddress,
  Refuse,
}

/// A stranger can write any address on a packet, so an address that isn't checked yet neither gets
/// much work out of us nor has its limit held against it.
fn judge(is_checked: bool, always_check: bool, handshakes: usize, has_too_many: bool) -> Verdict {
  if !is_checked && (always_check || handshakes >= MANY_HANDSHAKES || has_too_many) {
    return Verdict::CheckAddress;
  }
  if has_too_many {
    Verdict::Refuse
  } else {
    Verdict::Welcome
  }
}

async fn run(
  endpoint: Arc<Endpoint>,
  address: SocketAddr,
  port: u16,
  gateway: Arc<Gateway>,
  mut stopped: oneshot::Receiver<()>,
) {
  let (stop, stopping) = watch::channel(false);
  let door = Door {
    address,
    port,
    gateway,
    stopping,
    clients: Arc::default(),
    handshakes: Arc::default(),
    quiet: Arc::default(),
  };
  loop {
    tokio::select! {
      _ = &mut stopped => break,
      knock = endpoint.next() => match knock {
        Some(knock) => door.answer(knock),
        None => break,
      },
    }
  }
  endpoint.close_door();
  drop(door);
  let _ = stop.send(true);
  // Every connection holds a receiver until its last request is done.
  stop.closed().await;
}

/// What the connections of one address have in common.
struct Door {
  address: SocketAddr,
  port: u16,
  gateway: Arc<Gateway>,
  stopping: watch::Receiver<bool>,
  clients: Arc<Clients>,
  handshakes: Arc<AtomicUsize>,
  quiet: Arc<QuietLog>,
}

/// A handshake that is not over yet.
struct Handshake(Arc<AtomicUsize>);

impl Drop for Handshake {
  fn drop(&mut self) {
    self.0.fetch_sub(1, Ordering::Relaxed);
  }
}

impl Door {
  fn answer(&self, knock: Knock) {
    let (gateway, client) = (&self.gateway, knock.client().ip());
    let snapshot = gateway.snapshot();
    let quic = &snapshot.config.quic;
    let has_too_many = self.clients.number(client) >= quic.connections_per_client
      && !is_trusted(&snapshot.config.trusted_proxies, client);
    let verdict = judge(
      knock.has_checked_address(),
      quic.always_check_address,
      self.handshakes.load(Ordering::Relaxed),
      has_too_many,
    );
    let place = match verdict {
      Verdict::Welcome => {
        let place = gateway.places.try_take();
        if place.is_none() {
          gateway.places.refuse();
        }
        place
      }
      Verdict::CheckAddress => {
        count(&gateway.quic.checked);
        return knock.check_address();
      }
      Verdict::Refuse => None,
    };
    let Some(place) = place else {
      count(&gateway.quic.refused);
      return knock.refuse();
    };
    self.let_in(knock, place);
  }

  fn let_in(&self, knock: Knock, place: OwnedSemaphorePermit) {
    self.handshakes.fetch_add(1, Ordering::Relaxed);
    let handshake = Handshake(Arc::clone(&self.handshakes));
    let held = Held::new(self.stopping.clone(), place);
    let local = SocketAddr::new(knock.local_ip().unwrap_or(self.address.ip()), self.port);
    let (address, client) = (self.address, knock.client());
    let (gateway, clients) = (Arc::clone(&self.gateway), Arc::clone(&self.clients));
    let quiet = Arc::clone(&self.quiet);
    tokio::spawn(async move {
      let serve = serve(knock, handshake, address, local, gateway, clients, held);
      if let Err(error) = serve.await {
        quiet.log(&format!("{address} (HTTP/3): refused {client}: {error}"));
      }
    });
  }
}

fn takes_sessions(config: &Config, address: SocketAddr) -> bool {
  let mut servers = config.virtual_servers.iter();
  servers.any(|server| {
    let mut routes = server.routes.iter();
    server.enabled
      && server.listen.contains(&address)
      && routes.any(|route| route.webtransport.is_some())
  })
}

async fn serve(
  knock: Knock,
  handshake: Handshake,
  address: SocketAddr,
  local: SocketAddr,
  gateway: Arc<Gateway>,
  clients: Arc<Clients>,
  held: Held,
) -> Result<(), String> {
  let snapshot = gateway.snapshot();
  let address = snapshot.nearest(Protocol::Tcp, address, local);
  let tls = snapshot.tls.get(address).cloned();
  let Some((tls, config)) = tls.and_then(|tls| tls.http3.clone().map(|config| (tls, config)))
  else {
    knock.refuse();
    return Ok(());
  };
  let limits = snapshot.config.limits.clone();
  let early_data = config.max_early_data_size > 0;
  let terms = Terms {
    tls: config,
    early_data,
    handshake: limits.header_timeout,
    webtransport: takes_sessions(&snapshot.config, address),
    trace_folder: snapshot.config.quic.debug_folder.clone(),
  };
  let outdated = snapshot.outdated(address);
  // The connection may live long. It must not keep an old config alive.
  drop(snapshot);
  let connection = knock.accept(&terms, handshake).await?;
  count(&gateway.quic.connections);
  let _counted = clients.enter(connection.client().ip());
  let visitor = Arc::new(Visitor {
    listen: address,
    local,
    alt_svc: gateway.alt_svc(address),
    outdated,
    held: Arc::new(held),
    tls,
    connection: connection.clone(),
    ends: Mutex::new(None),
    gateway: Arc::clone(&gateway),
  });
  if !early_data {
    // Now, so that a client that asks for nothing counts too.
    drop(visitor.ends());
  }
  let leave = visitor.first_ends().have_to_leave();
  let limits = limentin_quic::Limits {
    head: limits.header_timeout,
    idle: limits.idle_timeout,
  };
  let telling = Telling::new(&gateway, &connection);
  let answer = {
    let visitor = Arc::clone(&visitor);
    move |mut request: Request<limentin_quic::Body>| {
      let ends = visitor.ends();
      let gateway = Arc::clone(&visitor.gateway);
      if request
        .extensions_mut()
        .remove::<limentin_quic::Early>()
        .is_some()
      {
        count(&gateway.quic.early_requests);
      }
      let wants_websocket = request.extensions_mut().remove::<WantsWebSocket>();
      if wants_websocket.is_some() {
        let websocket = hyper::ext::Protocol::from_static("websocket");
        request.extensions_mut().insert(websocket);
      }
      // The connection knows itself what is still open.
      Box::pin(async move { respond(&gateway, ends, request, Arc::new(())).await })
    }
  };
  let serve = connection.serve(limits, leave, answer);
  let tell = telling.again_and_again();
  tokio::select! {
    () = serve => {}
    () = tell => {}
  }
  Ok(())
}

/// The client of one connection.
struct Visitor {
  listen: SocketAddr,
  local: SocketAddr,
  alt_svc: Option<HeaderValue>,
  outdated: Option<watch::Receiver<bool>>,
  held: Arc<Held>,
  tls: Arc<limentin_tls::Listener>,
  connection: Connection,
  /// As of the last request.
  ends: Mutex<Option<Arc<Ends>>>,
  gateway: Arc<Gateway>,
}

impl Visitor {
  /// Both ends as they are now. A client can come from another address with every request.
  fn ends(&self) -> Arc<Ends> {
    let client = self.connection.client();
    let mut known = self.ends.lock().unwrap_or_else(PoisonError::into_inner);
    let tls = match known.as_ref() {
      Some(known) if known.client == client => return Arc::clone(known),
      Some(known) => {
        count(&self.gateway.quic.moves);
        known.tls.clone()
      }
      None => {
        let facts = self.connection.facts();
        self
          .tls
          .counts
          .add_one(facts.as_ref().is_some_and(|facts| facts.post_quantum));
        facts.map(|facts| tls_facts(facts, &self.tls))
      }
    };
    let ends = Arc::new(Ends {
      client,
      tls,
      ..self.first_ends()
    });
    *known = Some(Arc::clone(&ends));
    ends
  }

  /// Before anything is known about TLS.
  fn first_ends(&self) -> Ends {
    Ends {
      listen: self.listen,
      local: self.local,
      client: self.connection.client(),
      private_link: None,
      tls: None,
      alt_svc: self.alt_svc.clone(),
      outdated: self.outdated.clone(),
      held: Arc::clone(&self.held),
    }
  }
}

fn tls_facts(facts: Facts, tls: &limentin_tls::Listener) -> TlsFacts {
  let host = facts.host.map(|host| host.to_ascii_lowercase());
  let certificate = facts.certificate.as_deref();
  TlsFacts {
    version: "1.3",
    alpn: Some("h3".to_owned()),
    post_quantum: facts.post_quantum,
    certificates: tls.certificates(host.as_deref()),
    client: certificate.and_then(certificate_header),
    identity: certificate.and_then(Identity::of),
    host,
  }
}

/// Adds what a connection sent to the metrics, now and then and at its end.
struct Telling {
  gateway: Arc<Gateway>,
  connection: Connection,
  told: Mutex<Numbers>,
}

impl Telling {
  fn new(gateway: &Arc<Gateway>, connection: &Connection) -> Self {
    count(&gateway.quic.active);
    Self {
      gateway: Arc::clone(gateway),
      connection: connection.clone(),
      told: Mutex::default(),
    }
  }

  fn tell(&self) {
    let (now, quic) = (self.connection.numbers(), &self.gateway.quic);
    let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
    let before = std::mem::replace(&mut *told, now);
    let add = |to: &AtomicU64, now: u64, before: u64| {
      // A path starts to count again when the client moves.
      let new = now.checked_sub(before).unwrap_or(now);
      to.fetch_add(new, Ordering::Relaxed);
    };
    add(&quic.sent_packets, now.sent_packets, before.sent_packets);
    add(&quic.lost_packets, now.lost_packets, before.lost_packets);
  }

  async fn again_and_again(&self) {
    let mut next = interval(TELL_EVERY);
    loop {
      next.tick().await;
      self.tell();
    }
  }
}

impl Drop for Telling {
  fn drop(&mut self) {
    self.tell();
    self.gateway.quic.active.fetch_sub(1, Ordering::Relaxed);
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn an_unchecked_address_never_gets_much() {
    assert_eq!(judge(false, false, 0, false), Verdict::Welcome);
    assert_eq!(judge(false, true, 0, false), Verdict::CheckAddress);
    let many = MANY_HANDSHAKES;
    assert_eq!(judge(false, false, many, false), Verdict::CheckAddress);
    // Somebody else may be using its address.
    assert_eq!(judge(false, false, 0, true), Verdict::CheckAddress);
    assert_eq!(judge(true, true, many, false), Verdict::Welcome);
    assert_eq!(judge(true, false, 0, true), Verdict::Refuse);
  }

  #[test]
  fn clients_count_by_network() {
    let clients = Arc::new(Clients::default());
    let ip = |text: &str| text.parse::<IpAddr>().expect("an address");
    let one = clients.enter(ip("2001:db8::1"));
    let other = clients.enter(ip("2001:db8::ffff:1"));
    assert_eq!(clients.number(ip("2001:db8::2")), 2);
    assert_eq!(clients.number(ip("2001:db8:0:1::1")), 0);
    let _v4 = clients.enter(ip("10.0.0.1"));
    assert_eq!(clients.number(ip("::ffff:10.0.0.1")), 1);
    assert_eq!(clients.number(ip("10.0.0.2")), 0);
    drop((one, other));
    let left = clients.0.lock().expect("a lock").len();
    assert_eq!(left, 1);
  }
}
