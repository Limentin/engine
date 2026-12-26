use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use limentin_acme::{Challenges, needs_renewal, obtain};
use limentin_base::{Name, log};
use limentin_config::{Condition, Config};
use limentin_upstream::PoolStatus;
use serde::Serialize;
use tokio::sync::Mutex;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::{JoinHandle, spawn_blocking};
use tokio::time::{sleep, timeout};

use crate::explain::{Question, explain};
use crate::listen::{Places, Running, open};
use crate::snapshot::Snapshot;
use crate::tell::{Metrics, send_spans, tell_again_and_again};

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
  pub(crate) challenges: Challenges,
}

#[derive(Default)]
struct Addresses {
  open: HashMap<SocketAddr, Running>,
  /// Addresses that a config gave up, with requests that still finish.
  closing: Vec<JoinHandle<()>>,
  metrics: Option<Metrics>,
}

#[derive(Debug, Serialize)]
pub struct Status {
  pub certificates: Vec<CertificateStatus>,
  /// Addresses with TLS.
  pub tls: Vec<TlsStatus>,
  pub virtual_servers: Vec<VirtualServerStatus>,
  pub pools: Vec<PoolStatus>,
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
}

#[derive(Debug, Serialize)]
pub struct VirtualServerStatus {
  pub name: String,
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
    let places = Places::new(config.limits.connections);
    let snapshot = Snapshot::new(config.clone(), None).await?;
    let gateway = Arc::new(Self {
      snapshot: RwLock::new(Arc::new(snapshot)),
      addresses: Mutex::new(Addresses::default()),
      places,
      challenges: Challenges::default(),
    });
    gateway.apply(config).await?;
    tokio::spawn(tell_again_and_again(Arc::downgrade(&gateway)));
    tokio::spawn(look_after_files(Arc::downgrade(&gateway)));
    tokio::spawn(renew_certificates(Arc::downgrade(&gateway)));
    Ok(gateway)
  }

  pub(crate) fn snapshot(&self) -> Arc<Snapshot> {
    Arc::clone(&self.snapshot.read().unwrap_or_else(PoisonError::into_inner))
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
    let old = self.snapshot();
    let mut notes = Vec::new();
    if old.config.admin_socket != config.admin_socket {
      notes.push("the socket of the config API moves with the next start".to_owned());
    }
    let limits = config.limits.clone();
    let listeners = config.listeners.clone();
    let new = Snapshot::new(config, Some(&old)).await?;

    // Everything that can fail comes before the first change.
    let mut opened = Vec::new();
    for options in listeners {
      match addresses.open.get_mut(&options.address) {
        None => {
          let listener = open(&options).map_err(|error| error.to_string())?;
          opened.push((options, listener));
        }
        Some(running) => {
          let fixed = |o: &limentin_config::Listener| {
            (o.backlog, o.keepalive, o.receive_buffer, o.send_buffer)
          };
          if fixed(&running.options) != fixed(&options) {
            notes.push(format!(
              "{}: its new socket options start with the next start of the gateway",
              options.address
            ));
          }
        }
      }
    }

    // The old one stays open if the address is the same.
    let metrics = match new.config.metrics {
      Some(address) if addresses.metrics.as_ref().map(|open| open.address) != Some(address) => {
        Some(Some(Metrics::open(address, Arc::downgrade(self)).await?))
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
    let gone: Vec<SocketAddr> = addresses
      .open
      .keys()
      .filter(|address| !is_used(&new, **address))
      .copied()
      .collect();
    addresses.closing.retain(|task| !task.is_finished());
    for address in gone {
      if let Some(running) = addresses.open.remove(&address) {
        log(&format!("no longer listening on {}", running.local));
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

  /// Changes one entry of a table until the gateway stops. Without a value, it is removed.
  ///
  /// # Errors
  /// When there is no such table, or it can't have this key.
  pub async fn change_table(
    &self,
    name: &str,
    key: &str,
    value: Option<String>,
  ) -> Result<(), String> {
    let (snapshot, name, key) = (self.snapshot(), name.to_owned(), key.to_owned());
    let change = spawn_blocking(move || snapshot.tables().change(&name, &key, value));
    change.await.map_err(|error| error.to_string())?
  }

  /// Closes every address and lets open requests finish, for as long as the config allows.
  pub async fn stop(&self) {
    let limit = self.snapshot().config.limits.shutdown_timeout;
    let mut addresses = self.addresses.lock().await;
    let mut tasks = std::mem::take(&mut addresses.closing);
    tasks.extend(addresses.open.drain().map(|(_, running)| running.stop()));
    drop(addresses);
    let all = async {
      for task in tasks {
        let _ = task.await;
      }
    };
    if timeout(limit, all).await.is_err() {
      log("some requests did not finish in time and were cut");
    }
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
    let virtual_servers = snapshot
      .config
      .virtual_servers
      .iter()
      .map(|server| {
        let (active, requests, refused) = snapshot
          .counters(&server.name)
          .map(|counters| counters.numbers())
          .unwrap_or_default();
        VirtualServerStatus {
          name: server.name.to_string(),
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
      .collect();
    Status {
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

fn is_used(snapshot: &Snapshot, address: SocketAddr) -> bool {
  snapshot
    .config
    .listeners
    .iter()
    .any(|listener| listener.address == address)
}
