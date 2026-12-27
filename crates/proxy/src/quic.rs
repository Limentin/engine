//! HTTP/3. The same addresses, requests, rules and limits as over TCP.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use http::{HeaderValue, Request};
use limentin_base::QuietLog;
use limentin_calls::Gate;
use limentin_client::{TlsFacts, certificate_header, is_trusted};
use limentin_config::{Config, Http3, Listener, Protocol, ServerId, is_behind};
use limentin_message::WantsWebSocket;
use limentin_quic::{
  Attempt, Clients, Connection, DatagramsFor, Endpoint, Facts, Knock, Numbers, Recent, Terms,
  Verdict, judge,
};
use limentin_stream::is_of_use;
use limentin_tls::Identity;
use tokio::sync::{OwnedSemaphorePermit, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::interval;

use crate::forward::Ends;
use crate::gateway::Gateway;
use crate::lane::{between, go_one};
use crate::listen::{Held, respond};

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
  pub server_id: ServerId,
  /// For calls on the same port.
  pub beside: Beside,
  stop: Vec<oneshot::Sender<()>>,
  task: JoinHandle<()>,
}

impl Running {
  pub fn start(
    address: SocketAddr,
    endpoints: Vec<Endpoint>,
    beside: Beside,
    gateway: Arc<Gateway>,
  ) -> io::Result<Self> {
    let first = endpoints.first().ok_or(io::ErrorKind::NotFound)?;
    let local = first.local_addr()?;
    let server_id = gateway.server_id(&gateway.snapshot());
    let (mut stop, mut tasks) = (Vec::new(), Vec::new());
    let (clients, handshakes) = (Arc::default(), Arc::default());
    for (number, endpoint) in endpoints.into_iter().enumerate() {
      let (sender, stopped) = oneshot::channel();
      let (refused, checked) = (Recent::default(), Recent::default());
      let door = Door {
        address,
        port: local.port(),
        gateway: Arc::clone(&gateway),
        stopping: watch::channel(false).1,
        clients: Arc::clone(&clients),
        handshakes: Arc::clone(&handshakes),
        quiet: Arc::default(),
        checked,
        refused,
      };
      let run = run(Arc::new(endpoint), door, stopped);
      tasks.push(match limentin_workers::at(number) {
        Some(worker) => worker.spawn(run),
        None => tokio::spawn(run),
      });
      stop.push(sender);
    }
    let task = tokio::spawn(async move {
      for task in tasks {
        let _ = task.await;
      }
    });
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
    self.stop.into_iter().for_each(|stop| {
      let _ = stop.send(());
    });
    self.task
  }
}

/// The addresses that need a socket for HTTP/3.
pub fn to_open(config: &Config) -> Vec<Listener> {
  let all = || {
    config
      .listeners
      .iter()
      .filter(|one| one.http3 != Http3::Off && is_of_use(one.address))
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

fn count(number: &AtomicU64) {
  number.fetch_add(1, Ordering::Relaxed);
}

async fn run(endpoint: Arc<Endpoint>, mut door: Door, mut stopped: oneshot::Receiver<()>) {
  let (stop, stopping) = watch::channel(false);
  door.stopping = stopping;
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
  /// Attempts whose address was checked, and those that were turned away.
  checked: Recent<Attempt>,
  refused: Recent<Attempt>,
}

/// A handshake that is not over yet.
struct Handshake(Arc<AtomicUsize>);

impl Drop for Handshake {
  fn drop(&mut self) {
    self.0.fetch_sub(1, Ordering::Relaxed);
  }
}

impl Door {
  fn answer(&mut self, knock: Knock) {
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
      Verdict::Welcome => gateway.places.try_take(),
      Verdict::CheckAddress => {
        if self.checked.is_new(knock.attempt()) {
          count(&gateway.quic.checked);
        }
        return knock.check_address();
      }
      Verdict::Refuse => None,
    };
    let Some(place) = place else {
      if self.refused.is_new(knock.attempt()) {
        count(&gateway.quic.refused);
        if verdict == Verdict::Welcome {
          gateway.places.refuse();
        }
      }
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
    let worker = limentin_workers::near();
    let load = worker.map(|worker| worker.load());
    let task = async move {
      let _load = load;
      let serve = serve(knock, handshake, address, local, gateway, clients, held);
      if let Err(error) = serve.await {
        quiet.log(&format!("{address} (HTTP/3): refused {client}: {error}"));
      }
    };
    // QUIC goes on with a connection on the thread that accepts it.
    match worker {
      Some(worker) => drop(worker.spawn(task)),
      None => drop(tokio::spawn(task)),
    }
  }
}

fn datagrams_for(config: &Config, address: SocketAddr) -> DatagramsFor {
  let mut servers = config.virtual_servers.iter();
  let mut proxies = config.forward_proxies.iter();
  if servers.any(|server| {
    let mut routes = server.routes.iter();
    server.enabled
      && server.listen.contains(&address)
      && routes.any(|route| route.webtransport.is_some())
  }) {
    DatagramsFor::Sessions
  } else if proxies.any(|proxy| {
    let mut allow = proxy.allow.iter();
    proxy.enabled && proxy.listen.contains(&address) && allow.any(|one| one.udp)
  }) {
    DatagramsFor::Tunnels
  } else {
    DatagramsFor::Nothing
  }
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
  let address = snapshot.config.nearest(Protocol::Tcp, address, local);
  let tls = snapshot.tls.get(address).cloned();
  let Some((tls, config)) = tls.and_then(|tls| tls.http3.clone().map(|config| (tls, config)))
  else {
    knock.refuse();
    return Ok(());
  };
  let limits = snapshot.config.limits.clone();
  let early_data = config.max_early_data_size > 0;
  let datagrams = datagrams_for(&snapshot.config, address);
  let terms = Terms {
    tls: config,
    early_data,
    handshake: limits.header_timeout,
    datagrams,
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
  let tell = telling.again_and_again();
  if datagrams != DatagramsFor::Nothing || early_data {
    tokio::select! {
      () = connection.serve(limits, leave, answer) => {}
      () = tell => {}
    }
    return Ok(());
  }
  let answer = async |head, stream| {
    let ends = visitor.ends();
    go_one(head, stream, limits.idle, &gateway, &ends, &between(&ends)).await;
  };
  let answer = |head, stream| answer(head, stream);
  tokio::select! {
    () = connection.serve_requests(limits, leave, answer) => {}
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
