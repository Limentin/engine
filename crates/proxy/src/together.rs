//! For several gateways that work together: what one has to know of the others, and what they get
//! from it. How they talk is none of its business.

use std::pin::Pin;
use std::sync::Arc;

use limentin_access::Access;
use limentin_base::Name;
use limentin_cache::Purge;
use limentin_config::{Config, ServerId};
use limentin_limits::{Counters, Limiters};
use limentin_models::Models;
use limentin_quic::{Elsewhere, Moved, Ports};
use limentin_rules::{TableChange, Tables};
use limentin_stream::Sockets;
use limentin_streams::Dns;
use limentin_tls::Tls;
use limentin_upstream::Pools;
use limentin_webrtc::CallNews;
use tokio::task::spawn_blocking;

use crate::gateway::Gateway;
use crate::snapshot::Snapshot;

pub type Waiting<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// The other gateways.
pub trait Others: Elsewhere {
  /// Tells them all that is new and waits a moment until they know it. For somebody whose next
  /// request may already go to another one.
  fn settle(&self) -> Waiting<'_>;

  /// A session is due at its provider. A token for that is often good only once, so one gateway
  /// asks for all. After this, the session is either new or this gateway has to do it.
  fn renew<'a>(&'a self, sign_in: &'a Name, key: String) -> Waiting<'a>;

  /// Somebody told this gateway something that is meant for all.
  fn tell(&self, what: Said);

  /// Their names, and whether they are here.
  fn members(&self) -> Vec<(String, bool)>;
}

pub enum Said {
  Purge(String, Purge),
  Table(TableChange),
}

/// What gateways share, from the config that is in use now.
pub struct Parts(Arc<Snapshot>);

impl Parts {
  #[must_use]
  pub fn config(&self) -> &Config {
    &self.0.config
  }

  #[must_use]
  pub fn limiters(&self) -> &Limiters {
    &self.0.limiters
  }

  #[must_use]
  pub fn counts(&self) -> &Counters {
    &self.0.counts
  }

  #[must_use]
  pub fn access(&self) -> &Access {
    &self.0.access
  }

  #[must_use]
  pub fn models(&self) -> &Models {
    &self.0.models
  }

  #[must_use]
  pub fn pools(&self) -> &Pools {
    &self.0.pools
  }

  /// What the others don't know yet about calls, or everything, with the name of the `[[webrtc]]`.
  #[must_use]
  pub fn call_news(&self, everything: bool) -> Vec<(Name, CallNews)> {
    let doors = self.0.doors.all().into_iter();
    let news = doors.flat_map(|(name, door)| {
      let news = door.calls.news(everything).into_iter();
      news.map(move |news| (name.clone(), news))
    });
    news.collect()
  }

  pub fn hear_call(&self, door: &Name, news: CallNews) {
    self.0.hear_call(door, news);
  }

  #[must_use]
  pub fn tls(&self) -> &Tls {
    &self.0.tls
  }

  #[must_use]
  pub fn dns(&self) -> &Dns {
    &self.0.dns
  }

  #[must_use]
  pub fn tables(&self) -> &Tables {
    self.0.tables()
  }
}

impl Gateway {
  #[must_use]
  pub fn parts(&self) -> Parts {
    Parts(self.snapshot())
  }

  /// From now on, it works together with others. Only the first call counts.
  pub fn work_with(&self, others: Arc<dyn Others>) {
    self.quic_ports.work_with(Arc::clone(&others) as _);
    let _ = self.snapshot().others.set(others);
  }

  /// What stands in the ids of QUIC connections, so that others see whose they are.
  #[must_use]
  pub fn own_server_id(&self) -> Vec<u8> {
    self.server_id(&self.snapshot()).id
  }

  pub(crate) fn server_id(&self, snapshot: &Snapshot) -> ServerId {
    let given = snapshot.config.quic.server_id.clone();
    given.unwrap_or_else(|| {
      let secrets = snapshot.secrets.as_ref();
      let key = secrets.map(|secrets| secrets.key("ids of connections"));
      ServerId {
        id: self.run.to_vec(),
        key: key.and_then(|key| key.first_chunk().copied()),
        rotation: 0,
      }
    })
  }

  /// Names this process among those of the gateway.
  #[must_use]
  pub fn run(&self) -> [u8; 8] {
    self.run
  }

  /// All open addresses, for the process that replaces this one.
  #[must_use]
  pub fn sockets(&self) -> &Sockets {
    &self.sockets
  }

  /// Another process has the addresses now, and all that lasts. What is open here goes on until
  /// [`Gateway::stop`].
  pub fn give_away(&self) {
    self.quic_ports.give_away();
    self.snapshot().doors.give_away();
  }

  /// That one got a datagram for something that is still open here.
  pub fn came_back(&self, for_calls: bool, moved: Moved<'_>) {
    if for_calls {
      self.snapshot().doors.came_back(moved);
    } else {
      self.quic_ports.came_back(moved);
    }
  }

  /// The addresses for HTTP/3, for packets that come through other gateways.
  #[must_use]
  pub fn quic_ports(&self) -> &Arc<Ports> {
    &self.quic_ports
  }

  /// Whether a config could be used, with all files that it names. Nothing changes, and whether
  /// new addresses are free shows only when it is applied.
  ///
  /// # Errors
  /// Says why not.
  pub async fn try_out(&self, config: Config) -> Result<(), String> {
    let now = self.snapshot();
    Snapshot::new(config, Some(&now)).await.map(drop)
  }

  /// Throws answers out of a cache, here and on the others. Returns how many it were here.
  ///
  /// # Errors
  /// When there is no such cache.
  pub async fn purge(&self, cache: &str, purge: Purge) -> Result<usize, String> {
    let count = self.purge_here(cache, purge.clone()).await?;
    self.tell_others(|| Said::Purge(cache.to_owned(), purge));
    Ok(count)
  }

  /// The same only here.
  ///
  /// # Errors
  /// When there is no such cache.
  pub async fn purge_here(&self, cache: &str, purge: Purge) -> Result<usize, String> {
    let snapshot = self.snapshot();
    let mut caches = snapshot.caches();
    let found = caches.find(|one| one.config.name.as_str() == cache);
    let found = Arc::clone(found.ok_or_else(|| format!("there is no cache named {cache}"))?);
    // It may look at a million answers.
    let count = spawn_blocking(move || found.purge(&purge)).await;
    count.map_err(|error| error.to_string())
  }

  /// Changes one entry of a table until the gateway stops, here and on the others. Without a
  /// value, it is removed.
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
    let change = change.await.map_err(|error| error.to_string())??;
    self.tell_others(|| Said::Table(change));
    Ok(())
  }

  /// Ends the sessions of somebody who signed in, and returns how many there were.
  ///
  /// # Errors
  /// When there is no such sign-in.
  pub async fn sign_out(&self, sign_in: &str, user: &str) -> Result<usize, String> {
    let snapshot = self.snapshot();
    let mut all = snapshot.access.sign_ins.iter();
    let found = all.find(|(name, _)| name.as_str() == sign_in);
    let (_, found) = found.ok_or_else(|| format!("there is no sign-in named {sign_in}"))?;
    let count = found.it.end_user(user);
    snapshot.settle().await;
    Ok(count)
  }

  fn tell_others(&self, what: impl FnOnce() -> Said) {
    if let Some(others) = self.snapshot().others.get() {
      others.tell(what());
    }
  }
}

impl Snapshot {
  /// Until the other gateways know what this one knows, if there are any.
  pub async fn settle(&self) {
    if let Some(others) = self.others.get() {
      others.settle().await;
    }
  }
}
