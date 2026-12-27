//! Forward proxies at work: clients come in over HTTP, SOCKS5 or a network that brings them here,
//! and leave for the internet if the config lets them. `forward` decides, this crate carries.

mod answer;
mod let_in;
mod plain;
mod status;
mod udp;
mod visit;
mod way;

use std::any::Any;
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use limentin_access::{Access, Passwords};
use limentin_base::Name;
use limentin_client::TlsFacts;
use limentin_config::{Config, Field, ForwardProxy};
use limentin_forward::{Names, Traffic};
use limentin_limits::Limiters;
use limentin_limits::caps::Counters;
use limentin_quic::Clients;
use limentin_tls::Tls;
use limentin_upstream::Dial;

pub use answer::answer;
pub use let_in::let_in;
pub use status::{ForwardProxyStatus, tell};
pub use visit::{Seen, Visit};

use plain::Idle;
use way::Next;

/// What a forward proxy needs from the gateway around it, with one config.
pub trait Rooms: Send + Sync {
  fn config(&self) -> &Config;
  fn proxies(&self) -> &ForwardProxies;
  fn access(&self) -> &Access;
  fn passwords(&self, file: &Path) -> Option<&Passwords>;
  fn limiters(&self) -> &Limiters;
  fn counts(&self) -> &limentin_limits::Counters;
  /// Of a table, a counter and other things that aren't about one connection.
  fn look_up(&self, field: &Field, facts: &Seen<'_>) -> Option<Cow<'_, str>>;
  /// The last word about a connection, for the logs.
  fn is_over(&self, visit: &Visit);
}

/// Where the newest config is. A tunnel lives longer than many configs.
pub trait House: Send + Sync {
  /// `None` when the gateway has stopped.
  fn rooms(&self) -> Option<Arc<dyn Rooms>>;
}

/// Who asks.
pub struct Caller {
  /// The address in the config, which finds the proxy.
  pub listen: SocketAddr,
  /// What the client connected to.
  pub local: SocketAddr,
  pub client: SocketAddr,
  pub private_link: Option<String>,
  pub tls: Option<TlsFacts>,
}

/// Something that has to last as long as a tunnel.
pub type Guard = Arc<dyn Any + Send + Sync>;
/// Is ready when tunnels have to end.
pub type Leave = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The forward proxies of one config.
#[derive(Default)]
pub struct ForwardProxies {
  all: Vec<Arc<Proxy>>,
  by_address: HashMap<SocketAddr, usize>,
}

pub struct Proxy {
  pub config: ForwardProxy,
  direct: Dial,
  next: Option<Next>,
  idle: Idle,
  kept: Arc<Kept>,
}

/// What stays when the config changes.
#[derive(Default)]
struct Kept {
  counters: Arc<Counters>,
  clients: Arc<Clients>,
  traffic: Traffic,
  names: Names,
}

impl ForwardProxies {
  /// `file` has what is in the files of the config.
  ///
  /// # Errors
  /// When the password for a next proxy can't be used.
  pub fn new(
    config: &Config,
    tls: &Tls,
    file: impl Fn(&Path) -> Option<Bytes>,
    before: Option<&Self>,
  ) -> Result<Self, String> {
    let mut proxies = Self::default();
    for one in &config.forward_proxies {
      let known = before.and_then(|before| {
        let mut all = before.all.iter();
        all.find(|known| known.config.name == one.name)
      });
      let direct = Dial {
        tls: None,
        http2: false,
        timeout: config.limits.connect_timeout,
        keep: limentin_config::Keep::default(),
        source: one.source.clone(),
        other: None,
      };
      let next = one.next.as_ref().map(|next| {
        let dial = Dial {
          tls: tls.next_proxy(&one.name).cloned(),
          ..direct.clone()
        };
        Next::new(next, dial, &file).map_err(|error| format!("forward proxy {}: {error}", one.name))
      });
      if one.enabled {
        let addresses = one
          .listen
          .iter()
          .map(|address| (*address, proxies.all.len()));
        proxies.by_address.extend(addresses);
      }
      proxies.all.push(Arc::new(Proxy {
        next: next.transpose()?,
        config: one.clone(),
        direct,
        idle: Idle::default(),
        kept: known.map_or_else(Arc::default, |known| Arc::clone(&known.kept)),
      }));
    }
    Ok(proxies)
  }

  /// The one that has an address.
  #[must_use]
  pub fn at(&self, address: SocketAddr) -> Option<&Arc<Proxy>> {
    self.all.get(*self.by_address.get(&address)?)
  }
}

impl Proxy {
  #[must_use]
  pub fn name(&self) -> &Name {
    &self.config.name
  }

  /// Whether its connections say something before HTTP.
  #[must_use]
  pub fn needs_a_look(&self) -> bool {
    self.config.socks5 || self.config.transparent.is_some()
  }
}
