use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use http::HeaderValue;
use limentin_acme::{Challenges, needs_renewal, obtain};
use limentin_base::{Name, log};
use limentin_cache::CacheStatus;
use limentin_calls::{Gate, Source, WebRtcStatus};
use limentin_config::{
  Condition, Config, FilterMode, Http3, Listener, UdpListener, WebRtc, is_behind,
};
use limentin_devices::MqttStatus;
use limentin_models::{AiStatus, McpStatus};
use limentin_quic::{Endpoint, Ports};
use limentin_stream::{Place, Purpose, Sockets};
use limentin_tunnels::ForwardProxyStatus;
use limentin_upstream::PoolStatus;
use limentin_waf::Suggestion;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::{JoinHandle, spawn_blocking};
use tokio::time::{sleep, timeout};

use crate::api::Api;
use crate::explain::{Question, explain};
use crate::listen::Running;
use crate::quic;
use crate::snapshot::Snapshot;
use crate::tell::{Metrics, send_spans, tell_again_and_again};
use limentin_limits::Places;

const LOOK_FOR_FILES: Duration = Duration::from_secs(5);
const FIRST_WAIT: Duration = Duration::from_secs(60);
const LONGEST_WAIT: Duration = Duration::from_secs(6 * 60 * 60);
const WARN_AGAIN: Duration = Duration::from_secs(24 * 60 * 60);

/// The running gateway: its config, and the addresses it has open.
pub struct Gateway {
  snapshot: RwLock<Arc<Snapshot>>,
  /// Held while a config is applied, so that two never mix.
  addresses: Mutex<Addresses>,
  pub(crate) places: Places,
  /// For UDP sessions. Anyone can invent the address of a sender, so they must not take the places
  /// of connections.
  pub(crate) udp_places: Places,
  pub(crate) challenges: Challenges,
  pub(crate) quic: quic::Counts,
  quic_traces: limentin_quic::Traces,
  pub(crate) sockets: Sockets,
  pub(crate) api: OnceLock<Arc<dyn Api>>,
  is_leaving: AtomicBool,
  pub(crate) quic_ports: Arc<Ports>,
  /// Names this process in the ids of connections.
  pub(crate) run: [u8; 8],
  /// How each address tells its clients about HTTP/3.
  alt_svc: RwLock<HashMap<SocketAddr, HeaderValue>>,
}

#[derive(Default)]
struct Addresses {
  open: HashMap<SocketAddr, Running>,
  open_udp: HashMap<SocketAddr, limentin_streams::Running>,
  open_quic: HashMap<SocketAddr, quic::Running>,
  open_webrtc: HashMap<SocketAddr, limentin_calls::Running>,
  /// Addresses that a config gave up, with requests that still finish.
  closing: Vec<JoinHandle<()>>,
  metrics: Option<Metrics>,
}

/// What the process before leaves to the one that replaces it.
#[derive(Default)]
pub struct Before {
  pub sockets: Sockets,
  pub run: Option<[u8; 8]>,
}

impl Addresses {
  fn has(&self, (purpose, address): Place) -> bool {
    match purpose {
      Purpose::Tcp => self.open.contains_key(&address),
      Purpose::Udp => self.open_udp.contains_key(&address),
      Purpose::Quic => self.open_quic.contains_key(&address),
      Purpose::Calls => self.open_webrtc.contains_key(&address),
      Purpose::Metrics => {
        let open = self.metrics.as_ref();
        open.is_some_and(|open| open.address == address)
      }
    }
  }
}

#[derive(Debug, Serialize)]
pub struct Status {
  pub certificates: Vec<CertificateStatus>,
  /// Addresses with TLS.
  pub tls: Vec<TlsStatus>,
  pub virtual_servers: Vec<VirtualServerStatus>,
  pub pools: Vec<PoolStatus>,
  pub caches: Vec<CacheStatus>,
  pub sign_ins: Vec<SignInStatus>,
  pub filters: Vec<FilterStatus>,
  /// Addresses for calls.
  pub webrtc: Vec<WebRtcStatus>,
  pub forward_proxies: Vec<ForwardProxyStatus>,
  /// Connected devices.
  pub mqtt: Vec<MqttStatus>,
  /// Models, and servers with tools.
  pub ai: Vec<AiStatus>,
  pub mcp: Vec<McpStatus>,
}

#[derive(Debug, Serialize)]
pub struct SignInStatus {
  pub name: String,
  pub issuer: String,
  /// How many people are signed in, counting each browser.
  pub sessions: usize,
}

/// A filter for attacks, with its requests so far.
#[derive(Debug, Serialize)]
pub struct FilterStatus {
  pub name: String,
  pub mode: &'static str,
  pub rules: usize,
  /// Of its API.
  pub operations: usize,
  pub clean: u64,
  pub found: u64,
  pub refused: u64,
  pub unread: u64,
  /// Those that waited too long.
  pub late: u64,
}

#[derive(Debug, Serialize)]
pub struct CertificateStatus {
  pub name: String,
  pub hosts: Vec<String>,
  pub issuer: String,
  /// Such as `ML-DSA-65` or `P-256`.
  pub key: String,
  pub post_quantum: bool,
  pub days_left: u64,
  pub ends_soon: bool,
}

#[derive(Debug, Serialize)]
pub struct TlsStatus {
  pub address: SocketAddr,
  pub connections: u64,
  /// Those whose keys a quantum computer can't find.
  pub post_quantum: u64,
  /// Whether clients can use HTTP/3 here.
  pub http3: bool,
}

#[derive(Debug, Serialize)]
pub struct VirtualServerStatus {
  pub name: String,
  /// `http`, or `tcp` and `udp` for streams.
  pub protocol: &'static str,
  pub listen: Vec<SocketAddr>,
  /// `up`, `off`, or `down` when a pool it needs has no server.
  pub state: &'static str,
  pub active: usize,
  pub requests: u64,
  pub refused: u64,
}

impl Gateway {
  /// Opens every address of the config, or none.
  ///
  /// # Errors
  /// Says which address can't be opened, or what else is missing.
  pub async fn start(config: Config) -> Result<Arc<Self>, String> {
    let gateway = Self::prepare(config, Before::default()).await?;
    gateway.open().await?;
    Ok(gateway)
  }

  /// The same without its addresses, until [`Gateway::open`] is called.
  ///
  /// # Errors
  /// When a file is missing or wrong.
  pub async fn prepare(config: Config, before: Before) -> Result<Arc<Self>, String> {
    let places = Places::new(config.limits.connections);
    let udp_places = Places::new(config.limits.udp_sessions);
    let snapshot = Snapshot::new(config, None).await?;
    let mut run = fastrand::u64(..).to_be_bytes();
    if let (Some(first), Some(older)) = (run.first_mut(), before.run) {
      *first = older.first().map_or(0, |older| older.wrapping_add(1));
    }
    let gateway = Arc::new(Self {
      snapshot: RwLock::new(Arc::new(snapshot)),
      addresses: Mutex::new(Addresses::default()),
      places,
      udp_places,
      challenges: Challenges::default(),
      quic: quic::Counts::default(),
      quic_traces: limentin_quic::Traces::default(),
      sockets: before.sockets,
      api: OnceLock::new(),
      is_leaving: AtomicBool::new(false),
      quic_ports: Arc::new(Ports::new(run.first().copied().unwrap_or_default())),
      run,
      alt_svc: RwLock::default(),
    });
    // There is no other one yet.
    let _ = gateway.snapshot().gateway.set(Arc::downgrade(&gateway));
    Ok(gateway)
  }

  /// What answers on routes for the config API. Only the first call counts.
  pub fn answer_with(&self, api: Arc<dyn Api>) {
    let _ = self.api.set(api);
  }

  /// Lets clients in.
  ///
  /// # Errors
  /// Says which address can't be opened.
  pub async fn open(self: &Arc<Self>) -> Result<(), String> {
    self.apply(self.config()).await?;
    tokio::spawn(tell_again_and_again(Arc::downgrade(self)));
    tokio::spawn(crate::models::look_after(Arc::downgrade(self)));
    tokio::spawn(look_after_files(Arc::downgrade(self)));
    tokio::spawn(renew_certificates(Arc::downgrade(self)));
    Ok(())
  }

  pub(crate) fn snapshot(&self) -> Arc<Snapshot> {
    Arc::clone(&self.snapshot.read().unwrap_or_else(PoisonError::into_inner))
  }

  pub(crate) fn alt_svc(&self, address: SocketAddr) -> Option<HeaderValue> {
    let all = self.alt_svc.read().unwrap_or_else(PoisonError::into_inner);
    all.get(&address).cloned()
  }

  /// Changes to another config, all of it or nothing. Open requests finish with the config they
  /// started with. Returns what only a restart can change.
  ///
  /// # Errors
  /// Says why the config can't be used. The one before stays as it was.
  pub async fn apply(self: &Arc<Self>, config: Config) -> Result<Vec<String>, String> {
    let mut addresses = self.addresses.lock().await;
    self.apply_to(&mut addresses, config).await
  }

  /// Reads the files that the config names again if they changed.
  async fn read_new_files(self: &Arc<Self>) {
    let mut addresses = self.addresses.lock().await;
    let now = self.snapshot();
    let config = now.config.clone();
    if !matches!(spawn_blocking(move || now.have_new_files()).await, Ok(true)) {
      return;
    }
    match self.apply_to(&mut addresses, config).await {
      Ok(_) => log("changed files were read again"),
      // Often a file that somebody is still writing.
      Err(error) => log(&format!("new files, but the old ones stay in use: {error}")),
    }
  }

  async fn apply_to(
    self: &Arc<Self>,
    addresses: &mut Addresses,
    config: Config,
  ) -> Result<Vec<String>, String> {
    let done = Box::pin(self.change_to(addresses, config)).await;
    self.sockets.keep_only(|place| addresses.has(place));
    done
  }

  async fn change_to(
    self: &Arc<Self>,
    addresses: &mut Addresses,
    config: Config,
  ) -> Result<Vec<String>, String> {
    let old = self.snapshot();
    let mut notes = Vec::new();
    if old.config.admin_socket != config.admin_socket {
      notes.push("the socket of the config API moves with the next start".to_owned());
    }
    let limits = config.limits.clone();
    let listeners = to_open(&config);
    let udp_listeners = udp_to_open(&config);
    let new = Snapshot::new(config, Some(&old)).await?;

    let moving = new.config.cluster.iter().flat_map(|all| &all.addresses);
    let moving = moving.map(|one| one.address).collect();
    self.sockets.may_be_elsewhere(moving);
    // Everything that can fail comes before the first change.
    let mut opened = Vec::new();
    for options in &listeners {
      match addresses.open.get(&options.address) {
        None => {
          let listener = self
            .sockets
            .tcp(options)
            .map_err(|error| error.to_string())?;
          opened.push((options.clone(), listener));
        }
        Some(running) => {
          let fixed = |o: &Listener| {
            let buffers = (o.receive_buffer, o.send_buffer);
            (
              o.backlog,
              o.keepalive,
              buffers,
              o.interface.clone(),
              o.any_address,
            )
          };
          if fixed(&running.options) != fixed(options) {
            notes.push(format!(
              "{}: its new socket options start with the next start of the gateway",
              options.address
            ));
          }
        }
      }
    }

    let mut opened_udp = Vec::new();
    for options in &udp_listeners {
      match addresses.open_udp.get(&options.address) {
        None => {
          let socket = self
            .sockets
            .udp(Purpose::Udp, options)
            .map_err(|error| error.to_string())?;
          opened_udp.push((options.clone(), socket));
        }
        Some(running) if running.options != *options => notes.push(format!(
          "{} (UDP): its new socket options start with the next start of the gateway",
          options.address
        )),
        Some(_) => {}
      }
    }

    let mut opened_quic = Vec::new();
    for options in quic::to_open(&new.config) {
      let address = options.address;
      if let Some(running) = addresses.open_quic.get(&address) {
        if running.server_id != self.server_id(&new) {
          notes.push(format!(
            "{address} (HTTP/3): its new server_id starts with the next start of the gateway"
          ));
        }
        continue;
      }
      let port = port_of(&addresses.open, &opened, address);
      match self.open_quic(&options, port, &new).await {
        Ok((endpoint, beside)) => opened_quic.push((address, endpoint, beside)),
        Err(error) if options.http3 == Http3::On => return Err(error),
        Err(error) => {
          let note = format!("{error}, so its clients get no HTTP/3");
          log(&note);
          notes.push(note);
        }
      }
    }

    let quic = |address: &SocketAddr| {
      let mut opened = opened_quic.iter();
      let new = opened.find(|(opened, ..)| opened == address);
      let open = || addresses.open_quic.get(address).map(|open| &open.beside);
      new.map(|(_, _, beside)| beside).or_else(open)
    };
    let mut opened_webrtc = Vec::new();
    for options in &new.config.webrtc {
      let source = open_webrtc(
        options,
        quic(&options.listen),
        &addresses.open_webrtc,
        &self.sockets,
      )?;
      opened_webrtc.extend(source.map(|source| (options.clone(), source)));
    }

    // The old one stays open if the address is the same.
    let metrics = match new.config.metrics {
      Some(address) if addresses.metrics.as_ref().map(|open| open.address) != Some(address) => {
        Some(Some(
          Metrics::open(address, &self.sockets, Arc::downgrade(self)).await?,
        ))
      }
      Some(_) => None,
      None => Some(None),
    };

    let new = Arc::new(new);
    new.pools.start_checks();
    *self
      .snapshot
      .write()
      .unwrap_or_else(PoisonError::into_inner) = Arc::clone(&new);
    old.make_way_for(&new);
    if let Some(metrics) = metrics {
      if let Some(open) = &metrics {
        log(&format!("metrics on http://{}/metrics", open.local));
      }
      addresses.metrics = metrics;
    }
    self.places.resize(limits.connections);
    self.udp_places.resize(limits.udp_sessions);
    for (options, listener) in opened {
      let address = options.address;
      match Running::start(options, listener, Arc::clone(self)) {
        Ok(running) => {
          log(&format!("listening on {}", running.local));
          addresses.open.insert(address, running);
        }
        Err(error) => notes.push(format!("{address}: {error}")),
      }
    }
    for (options, socket) in opened_udp {
      let address = options.address;
      match limentin_streams::Running::start(options, socket, Arc::clone(self) as _) {
        Ok(running) => {
          log(&format!("listening on {} (UDP)", running.local));
          addresses.open_udp.insert(address, running);
        }
        Err(error) => notes.push(format!("{address} (UDP): {error}")),
      }
    }
    for (address, endpoint, beside) in opened_quic {
      match quic::Running::start(address, endpoint, beside, Arc::clone(self)) {
        Ok(running) => {
          log(&format!("listening on {} (HTTP/3)", running.local));
          addresses.open_quic.insert(address, running);
        }
        Err(error) => notes.push(format!("{address} (HTTP/3): {error}")),
      }
    }
    notes.extend(self.change_webrtc(addresses, opened_webrtc, &new));
    let stays = quic::to_open(&new.config);
    let is_gone = |address: &&SocketAddr| stays.iter().all(|one| one.address != **address);
    let gone = addresses.open_quic.keys().filter(is_gone).copied();
    for address in gone.collect::<Vec<_>>() {
      if let Some(running) = addresses.open_quic.remove(&address) {
        log(&format!(
          "no longer listening on {} (HTTP/3)",
          running.local
        ));
        addresses.closing.push(running.stop());
      }
    }
    let announcements = quic::announcements(&new.config, &addresses.open_quic);
    *self.alt_svc.write().unwrap_or_else(PoisonError::into_inner) = announcements;
    let is_gone = |address: &&SocketAddr| listeners.iter().all(|one| one.address != **address);
    let gone: Vec<SocketAddr> = addresses.open.keys().filter(is_gone).copied().collect();
    addresses.closing.retain(|task| !task.is_finished());
    for address in gone {
      if let Some(running) = addresses.open.remove(&address) {
        log(&format!("no longer listening on {}", running.local));
        addresses.closing.push(running.stop());
      }
    }
    let is_gone = |address: &&SocketAddr| {
      let mut listeners = udp_listeners.iter();
      listeners.all(|one| one.address != **address)
    };
    let gone = addresses.open_udp.keys().filter(is_gone).copied();
    for address in gone.collect::<Vec<_>>() {
      if let Some(running) = addresses.open_udp.remove(&address) {
        log(&format!("no longer listening on {} (UDP)", running.local));
        addresses.closing.push(running.stop());
      }
    }
    Ok(notes)
  }

  #[must_use]
  pub fn config(&self) -> Config {
    self.snapshot().config.clone()
  }

  /// The real addresses, also when the config asks for port 0.
  pub async fn addresses(&self) -> Vec<SocketAddr> {
    let addresses = self.addresses.lock().await;
    let mut all: Vec<_> = addresses.open.values().map(|open| open.local).collect();
    all.sort_unstable();
    all
  }

  async fn open_quic(
    &self,
    options: &Listener,
    port: u16,
    new: &Snapshot,
  ) -> Result<(Endpoint, quic::Beside), String> {
    let listener = new.tls.get(options.address);
    let tls = listener.and_then(|listener| listener.http3.clone());
    let tls = tls.ok_or("no TLS for HTTP/3")?;
    let secret = match new.config.cookie_secret_file.clone() {
      None => new.secrets.as_ref().map(|all| all.key("quic").to_vec()),
      Some(file) => {
        let bytes = spawn_blocking(move || std::fs::read(file)).await;
        bytes.map_err(|error| error.to_string())?.ok()
      }
    };
    let id = self.server_id(new);
    let traces = self.quic_traces.clone();
    let socket = self
      .sockets
      .quic(options, port)
      .map_err(|error| error.to_string())?;
    let gate = Arc::new(Gate::default());
    let strangers = gate.as_strangers();
    let wrong = |error| format!("{} (HTTP/3): {error}", options.address);
    let beside = quic::Beside {
      gate,
      socket: socket.try_clone().map_err(wrong)?,
    };
    let endpoint = Endpoint::open(
      socket,
      tls,
      Some(&id),
      secret.as_deref(),
      traces,
      strangers,
      &self.quic_ports,
    );
    Ok((endpoint.map_err(wrong)?, beside))
  }

  /// Opens and closes addresses for calls, and tells the others what is new.
  fn change_webrtc(
    self: &Arc<Self>,
    addresses: &mut Addresses,
    opened: Vec<(WebRtc, Source)>,
    new: &Snapshot,
  ) -> Vec<String> {
    let mut notes = Vec::new();
    for (options, source) in opened {
      let address = options.listen;
      let gateway = Arc::downgrade(self);
      // Nobody can tell the two ends that the gateway leaves, so they get the time to finish. The
      // rest is for the logs.
      let rest = move || {
        let gateway = gateway.upgrade();
        let limit = gateway.map(|gateway| gateway.snapshot().config.limits.shutdown_timeout);
        limit.unwrap_or_default() / 3
      };
      match limentin_calls::Running::start(
        &options,
        source,
        new.relay_secret(&options).as_deref(),
        rest,
        Arc::clone(&self.quic_ports),
      ) {
        Ok(running) => {
          log(&format!("listening on {} (WebRTC)", running.local()));
          addresses.open_webrtc.insert(address, running);
        }
        Err(error) => notes.push(format!("{address} (WebRTC): {error}")),
      }
    }
    let all = &new.config.webrtc;
    let is_gone = |address: &&SocketAddr| all.iter().all(|one| one.listen != **address);
    let gone = addresses.open_webrtc.keys().filter(is_gone).copied();
    for address in gone.collect::<Vec<_>>() {
      if let Some(running) = addresses.open_webrtc.remove(&address) {
        log(&format!(
          "no longer listening on {} (WebRTC)",
          running.local()
        ));
        addresses.closing.push(running.stop());
      }
    }
    let doors = all.iter().filter_map(|options| {
      let door = &addresses.open_webrtc.get(&options.listen)?.door;
      door.change(options, new.relay_secret(options).as_deref());
      Some((options.name.clone(), Arc::clone(door)))
    });
    new.doors.set(doors.collect());
    notes
  }

  /// The addresses for calls.
  pub async fn webrtc_addresses(&self) -> Vec<SocketAddr> {
    let addresses = self.addresses.lock().await;
    let open = addresses.open_webrtc.values();
    let mut all: Vec<_> = open.map(limentin_calls::Running::local).collect();
    all.sort_unstable();
    all
  }

  /// The same for UDP.
  pub async fn udp_addresses(&self) -> Vec<SocketAddr> {
    let addresses = self.addresses.lock().await;
    let open = addresses.open_udp.values();
    let mut all: Vec<_> = open.map(|open| open.local).collect();
    all.sort_unstable();
    all
  }

  /// Where the metrics are.
  pub async fn metrics_address(&self) -> Option<SocketAddr> {
    let addresses = self.addresses.lock().await;
    addresses.metrics.as_ref().map(|open| open.local)
  }

  /// Shows what would become of a request, one line for each step. It is sent nowhere.
  ///
  /// # Errors
  /// When the question itself makes no sense.
  pub fn explain(&self, question: Question) -> Result<Vec<String>, String> {
    explain(&self.snapshot(), question)
  }

  /// Sends the next requests that fit, in JSON, once they are over. Dropping the channel ends it.
  pub fn capture(
    &self,
    when: Option<Condition>,
    count: usize,
    bodies: bool,
  ) -> UnboundedReceiver<String> {
    self.snapshot().observer.captures.start(when, count, bodies)
  }

  /// All entries of a table, with the changes since the start.
  ///
  /// # Errors
  /// When there is no such table.
  pub async fn table(&self, name: &str) -> Result<BTreeMap<String, String>, String> {
    let (snapshot, name) = (self.snapshot(), name.to_owned());
    let list = spawn_blocking(move || snapshot.tables().list(&name));
    list.await.map_err(|error| error.to_string())?
  }

  /// What a filter found so far, the most frequent first.
  ///
  /// # Errors
  /// When there is no such filter.
  pub fn findings(&self, filter: &str) -> Result<Vec<Suggestion>, String> {
    let snapshot = self.snapshot();
    let mut all = snapshot.waf.filters.iter();
    let found = all.find(|(name, _)| name.as_str() == filter);
    let (_, found) = found.ok_or_else(|| format!("there is no filter named {filter}"))?;
    Ok(found.counts.seen.suggestions())
  }

  /// Writes down how much of the quotas of API keys and of the budgets for AI models is used up.
  async fn save_usage(&self) {
    if self.quic_ports.are_given_away() {
      // The next process counts now.
      return;
    }
    let models = Arc::clone(&self.snapshot().models);
    if let Ok(Err(error)) = spawn_blocking(move || models.save()).await {
      log(&format!("the usage of AI models was not saved: {error}"));
    }
    let access = Arc::clone(&self.snapshot().access);
    let wrong = spawn_blocking(move || access.save()).await;
    for error in wrong.unwrap_or_default() {
      log(&format!("the usage of API keys was not saved: {error}"));
    }
  }

  /// From now on, each answer tells its HTTP/1 client to connect again for the next request.
  pub fn send_clients_away(&self) {
    self.is_leaving.store(true, Ordering::Release);
  }

  pub(crate) fn is_leaving(&self) -> bool {
    self.is_leaving.load(Ordering::Acquire)
  }

  /// Closes every address and lets open requests finish, for as long as the config allows.
  pub async fn stop(&self) {
    let limit = self.snapshot().config.limits.shutdown_timeout;
    let mut addresses = self.addresses.lock().await;
    let mut tasks = std::mem::take(&mut addresses.closing);
    tasks.extend(addresses.open.drain().map(|(_, running)| running.stop()));
    let quic = addresses.open_quic.drain();
    tasks.extend(quic.map(|(_, running)| running.stop()));
    let webrtc = addresses.open_webrtc.drain();
    tasks.extend(webrtc.map(|(_, running)| running.stop()));
    tasks.extend(
      addresses
        .open_udp
        .drain()
        .map(|(_, running)| running.stop()),
    );
    addresses.metrics = None;
    drop(addresses);
    self.sockets.keep_only(|_| false);
    let all = async {
      for task in tasks {
        let _ = task.await;
      }
    };
    if timeout(limit, all).await.is_err() {
      log("some requests did not finish in time and were cut");
    }
    self.save_usage().await;
    let snapshot = self.snapshot();
    let _ = send_spans(&snapshot).await;
    let _ = spawn_blocking(move || snapshot.observer.logs.finish()).await;
  }

  #[must_use]
  pub fn status(&self) -> Status {
    let snapshot = self.snapshot();
    let pools = snapshot.pools.status();
    let certificates = snapshot
      .tls
      .status()
      .into_iter()
      .map(|one| CertificateStatus {
        name: one.name,
        hosts: one.hosts,
        issuer: one.issuer,
        key: one.key,
        post_quantum: one.post_quantum,
        days_left: one.days_left,
        ends_soon: one.ends_soon,
      });
    let tls = snapshot.config.listeners.iter().filter_map(|listener| {
      let numbers = snapshot.tls.get(listener.address)?.counts.numbers();
      Some(TlsStatus {
        address: listener.address,
        connections: numbers.all,
        post_quantum: numbers.post_quantum,
        http3: self.alt_svc(listener.address).is_some(),
      })
    });
    let has_server = |name: &str| {
      pools.iter().any(|pool| {
        pool.name == name
          && pool
            .servers
            .iter()
            .any(|server| !matches!(server.state, "down" | "offline"))
      })
    };
    let numbers = |name: &Name| {
      let counters = snapshot.counters(name);
      counters
        .map(|counters| counters.numbers())
        .unwrap_or_default()
    };
    let streams = snapshot.config.streams.iter().map(|stream| {
      let (active, requests, refused) = numbers(&stream.name);
      let pool = stream.pool.as_ref();
      VirtualServerStatus {
        name: stream.name.to_string(),
        protocol: stream.protocol.name(),
        listen: stream.listen.clone(),
        state: match (stream.enabled, pool.map(|pool| has_server(pool.as_str()))) {
          (false, _) => "off",
          (true, Some(false)) => "down",
          _ => "up",
        },
        active,
        requests,
        refused,
      }
    });
    let virtual_servers = snapshot
      .config
      .virtual_servers
      .iter()
      .map(|server| {
        let (active, requests, refused) = numbers(&server.name);
        VirtualServerStatus {
          name: server.name.to_string(),
          protocol: "http",
          listen: server.listen.clone(),
          state: if !server.enabled {
            "off"
          } else if server
            .routes
            .iter()
            .filter_map(|route| route.pool.as_ref())
            .all(|pool| has_server(pool.as_str()))
          {
            "up"
          } else {
            "down"
          },
          active,
          requests,
          refused,
        }
      })
      .chain(streams)
      .collect();
    let sign_ins = snapshot.config.sign_ins.iter().filter_map(|one| {
      Some(SignInStatus {
        name: one.name.to_string(),
        issuer: one.issuer.address.clone(),
        sessions: snapshot.access.sign_ins.get(&one.name)?.it.count(),
      })
    });
    let filters = snapshot.config.filters.iter().filter_map(|one| {
      let part = snapshot.waf.filters.get(&one.name)?;
      let (rules, operations) = part.it.size();
      let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
      Some(FilterStatus {
        name: one.name.to_string(),
        mode: match one.mode {
          FilterMode::Watch => "watch",
          FilterMode::Block => "block",
        },
        rules,
        operations,
        clean: read(&part.counts.clean),
        found: read(&part.counts.found),
        refused: read(&part.counts.refused),
        unread: read(&part.counts.unread),
        late: read(&part.counts.late),
      })
    });
    Status {
      filters: filters.collect(),
      sign_ins: sign_ins.collect(),
      caches: snapshot.caches().map(|cache| cache.status()).collect(),
      webrtc: snapshot.doors.status(),
      forward_proxies: snapshot.proxies.status(),
      mqtt: snapshot.devices.status(),
      ai: snapshot.models.status(),
      mcp: snapshot.models.status_of_tools(),
      certificates: certificates.collect(),
      tls: tls.collect(),
      virtual_servers,
      pools,
    }
  }
}

async fn look_after_files(gateway: Weak<Gateway>) {
  let mut warned: Option<Instant> = None;
  loop {
    let Some(gateway) = gateway.upgrade() else {
      return;
    };
    gateway.read_new_files().await;
    gateway.save_usage().await;
    if warned.is_none_or(|warned| warned.elapsed() > WARN_AGAIN) {
      for certificate in gateway.snapshot().tls.status() {
        if certificate.ends_soon {
          log(&format!(
            "certificate {} ends in {} days",
            certificate.name, certificate.days_left
          ));
          warned = Some(Instant::now());
        }
      }
    }
    drop(gateway);
    sleep(LOOK_FOR_FILES).await;
  }
}

/// Keeps automatic certificates new. It only writes their files, which are noticed like any others.
async fn renew_certificates(gateway: Weak<Gateway>) {
  let mut waiting: HashMap<Name, (Instant, u32)> = HashMap::new();
  let mut tried = None;
  loop {
    let Some((config, challenges)) = gateway
      .upgrade()
      .map(|gateway| (gateway.config(), gateway.challenges.clone()))
    else {
      return;
    };
    let settings = (config.acme.clone(), config.certificates.clone());
    if tried.as_ref() != Some(&settings) {
      // Whatever failed before may work now.
      waiting.clear();
      tried = Some(settings);
    }
    for certificate in &config.certificates {
      let Some(acme) = &config.acme else { continue };
      let name = &certificate.name;
      if waiting
        .get(name)
        .is_some_and(|(next, _)| *next > Instant::now())
      {
        continue;
      }
      let known = certificate.clone();
      if !matches!(
        spawn_blocking(move || needs_renewal(&known)).await,
        Ok(true)
      ) {
        continue;
      }
      match obtain(acme, certificate, &challenges).await {
        Ok(()) => {
          log(&format!("certificate {name}: a new one is here"));
          waiting.remove(name);
        }
        Err(error) => {
          // Authorities count failures, and stop answering after too many.
          let failed = waiting.get(name).map_or(1, |(_, failed)| failed + 1);
          let wait = FIRST_WAIT
            .saturating_mul(1 << failed.min(10))
            .min(LONGEST_WAIT);
          log(&format!(
            "certificate {name}: no new one, next try in {} minutes: {error}",
            wait.as_secs() / 60
          ));
          waiting.insert(name.clone(), (Instant::now() + wait, failed));
        }
      }
    }
    sleep(LOOK_FOR_FILES).await;
  }
}

/// The port that an address really has, also when the config asks for port 0.
fn port_of(
  open: &HashMap<SocketAddr, Running>,
  opened: &[(Listener, TcpListener)],
  address: SocketAddr,
) -> u16 {
  let new = opened
    .iter()
    .find(|(options, _)| options.address == address);
  let new = new.and_then(|(_, listener)| listener.local_addr().ok());
  let local = new.or_else(|| open.get(&address).map(|running| running.local));
  local.unwrap_or(address).port()
}

/// The addresses that need a socket. `0.0.0.0:80` also gets what is for `10.0.0.1:80`, and the
/// system refuses a socket for both.
fn to_open(config: &Config) -> Vec<Listener> {
  let all = &config.listeners;
  let addresses = || all.iter().map(|one| one.address);
  let needs_one = |one: &&Listener| !is_behind(one.address, addresses());
  all.iter().filter(needs_one).cloned().collect()
}

/// `None`: it is open already.
fn open_webrtc(
  options: &WebRtc,
  quic: Option<&quic::Beside>,
  open: &HashMap<SocketAddr, limentin_calls::Running>,
  sockets: &Sockets,
) -> Result<Option<Source>, String> {
  let address = options.listen;
  if let Some(running) = open.get(&address) {
    if running.is_shared != quic.is_some() {
      return Err(format!(
        "{address} (WebRTC): with calls on it, HTTP/3 can only come or go with the next start of \
         the gateway"
      ));
    }
    return Ok(None);
  }
  let source = match quic {
    Some(beside) => {
      let socket = beside.socket.try_clone();
      let socket = socket.and_then(limentin_stream::Socket::beside_quic);
      socket.map(|socket| Source::Shared(Arc::clone(&beside.gate), socket))
    }
    None => {
      let options = UdpListener {
        address,
        interface: None,
        receive_buffer: None,
        send_buffer: None,
      };
      sockets.udp(Purpose::Calls, &options).map(Source::Own)
    }
  };
  let source = source.map_err(|error| format!("{address} (WebRTC): {error}"))?;
  Ok(Some(source))
}

fn udp_to_open(config: &Config) -> Vec<UdpListener> {
  let all = &config.udp_listeners;
  let addresses = || all.iter().map(|one| one.address);
  let needs_one = |one: &&UdpListener| !is_behind(one.address, addresses());
  all.iter().filter(needs_one).cloned().collect()
}
