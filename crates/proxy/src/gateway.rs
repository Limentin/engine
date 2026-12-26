use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, PoisonError, RwLock};

use limentin_base::log;
use limentin_config::Config;
use limentin_upstream::PoolStatus;
use serde::Serialize;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::listen::{Places, Running, open};
use crate::snapshot::Snapshot;

/// The running gateway: its config, and the addresses it has open.
pub struct Gateway {
  snapshot: RwLock<Arc<Snapshot>>,
  /// Held while a config is applied, so that two never mix.
  addresses: Mutex<Addresses>,
  pub(crate) places: Places,
}

#[derive(Default)]
struct Addresses {
  open: HashMap<SocketAddr, Running>,
  /// Addresses that a config gave up, with requests that still finish.
  closing: Vec<JoinHandle<()>>,
}

#[derive(Debug, Serialize)]
pub struct Status {
  pub virtual_servers: Vec<VirtualServerStatus>,
  pub pools: Vec<PoolStatus>,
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
    });
    gateway.apply(config).await?;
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

    let new = Arc::new(new);
    new.pools.start_checks();
    *self
      .snapshot
      .write()
      .unwrap_or_else(PoisonError::into_inner) = Arc::clone(&new);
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
  }

  #[must_use]
  pub fn status(&self) -> Status {
    let snapshot = self.snapshot();
    let pools = snapshot.pools.status();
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
            .all(|route| has_server(route.pool.as_str()))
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
      virtual_servers,
      pools,
    }
  }
}

fn is_used(snapshot: &Snapshot, address: SocketAddr) -> bool {
  snapshot
    .config
    .listeners
    .iter()
    .any(|listener| listener.address == address)
}
