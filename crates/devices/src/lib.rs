//! Connected devices at work: who they are, what they may do, and which broker they talk to.
//! `mqtt` reads and carries their packets, this crate decides with the config in its hands.

mod groups;
mod serve;
mod sign_in;
mod status;
mod visit;

use std::any::Any;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use bytes::Bytes;
use limentin_access::{Access, Passwords};
use limentin_base::Name;
use limentin_client::TlsFacts;
use limentin_config::{Config, Field, Mqtt};
use limentin_limits::Limiters;
use limentin_limits::caps::{Counters, Full, Inside};
use limentin_upstream::Pools;

pub use serve::serve;
pub use status::{GroupStatus, MqttStatus, tell};
pub use visit::{Seen, Visit};

/// What devices need from the gateway around them, with one config.
pub trait Rooms: Send + Sync {
  fn config(&self) -> &Config;
  fn pools(&self) -> &Pools;
  fn access(&self) -> &Access;
  fn passwords(&self, file: &Path) -> Option<&Passwords>;
  /// What is in the file of a secret.
  fn secret(&self, file: &Path) -> Option<Bytes>;
  fn limiters(&self) -> &Limiters;
  fn counts(&self) -> &limentin_limits::Counters;
  /// Of a table, a counter and other things that aren't about one connection.
  fn look_up(&self, field: &Field, facts: &Seen<'_>) -> Option<Cow<'_, str>>;
  /// The last word about a connection, for the logs.
  fn is_over(&self, visit: &Visit);
}

/// Where the newest config is. A device stays longer than many configs.
pub trait House: Send + Sync {
  /// `None` when the gateway has stopped.
  fn rooms(&self) -> Option<Arc<dyn Rooms>>;
}

/// Who comes.
pub struct Caller {
  /// What the client connected to.
  pub local: SocketAddr,
  pub client: SocketAddr,
  pub private_link: Option<String>,
  pub tls: Option<TlsFacts>,
  /// `mqtt` or `websocket`.
  pub protocol: &'static str,
}

/// Something that has to last as long as a connection.
pub type Guard = Arc<dyn Any + Send + Sync>;
/// Is ready when a device has to leave.
pub type Leave = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The `[[mqtt]]` of one config.
#[derive(Default)]
pub struct Devices {
  all: Vec<Arc<Service>>,
}

pub struct Service {
  pub config: Mqtt,
  kept: Arc<Kept>,
}

/// What stays when the config changes.
#[derive(Default)]
struct Kept {
  counters: Arc<Counters>,
  groups: Mutex<HashMap<Name, Arc<Numbers>>>,
  /// How often something ended or was refused, by the reason.
  ends: Mutex<BTreeMap<&'static str, u64>>,
  refusals: Mutex<BTreeMap<&'static str, u64>>,
}

/// Of one group.
#[derive(Default)]
struct Numbers {
  active: AtomicU64,
  connections: AtomicU64,
  published: AtomicU64,
  delivered: AtomicU64,
  refused_messages: AtomicU64,
  refused_filters: AtomicU64,
}

impl Kept {
  fn group(&self, name: &Name) -> Arc<Numbers> {
    let mut groups = self.groups.lock().unwrap_or_else(PoisonError::into_inner);
    Arc::clone(groups.entry(name.clone()).or_default())
  }
}

fn count(counts: &Mutex<BTreeMap<&'static str, u64>>, reason: &'static str) {
  let mut counts = counts.lock().unwrap_or_else(PoisonError::into_inner);
  *counts.entry(reason).or_default() += 1;
}

impl Devices {
  #[must_use]
  pub fn new(config: &Config, before: Option<&Self>) -> Self {
    let one = |config: &Mqtt| {
      let known = before.and_then(|before| before.named(&config.name));
      Arc::new(Service {
        config: config.clone(),
        kept: known.map_or_else(Arc::default, |known| Arc::clone(&known.kept)),
      })
    };
    Self {
      all: config.mqtt.iter().map(one).collect(),
    }
  }

  /// The one that has an address.
  #[must_use]
  pub fn at(&self, address: SocketAddr) -> Option<&Arc<Service>> {
    let mut all = self.all.iter();
    all.find(|one| one.config.enabled && one.config.listen.contains(&address))
  }

  #[must_use]
  pub fn named(&self, name: &Name) -> Option<&Arc<Service>> {
    self.all.iter().find(|one| one.config.name == *name)
  }
}

impl Service {
  /// A place for a device, before anything costs time. `None`: there is none.
  #[must_use]
  pub fn enter(&self) -> Option<Inside> {
    let config = &self.config;
    let (most, rate) = (config.connections, config.connections_per_second);
    let entered = self.kept.counters.enter(most, rate, Instant::now());
    let refused = |full| {
      let reason = match full {
        Full::TooMany => "too many",
        Full::TooFast => "too fast",
      };
      count(&self.kept.refusals, reason);
    };
    entered.map_err(refused).ok()
  }
}
