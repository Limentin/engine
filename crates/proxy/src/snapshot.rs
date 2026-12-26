use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use limentin_base::Name;
use limentin_config::Config;
use limentin_http::Body;
use limentin_tls::Tls;
use limentin_upstream::{Backends, Pools};
use tokio::sync::watch;
use tokio::task::spawn_blocking;

use crate::caps::Counters;

/// One config and everything made from it. A request keeps the snapshot it started with.
pub struct Snapshot {
  pub config: Config,
  pub tls: Arc<Tls>,
  pub pools: Pools,
  backends: HashMap<Name, Backends<Body>>,
  counters: HashMap<Name, Arc<Counters>>,
  /// For each address with TLS: turns true once other clients are let in than before, such as after
  /// a certificate was revoked. Then the connections from before have to end.
  outdated: HashMap<SocketAddr, watch::Sender<bool>>,
}

impl Snapshot {
  /// # Errors
  /// When something outside the config can't be used, such as the file of a secret.
  pub async fn new(config: Config, before: Option<&Self>) -> Result<Self, String> {
    let tls = {
      let (config, before) = (config.clone(), before.map(|before| Arc::clone(&before.tls)));
      // It reads files.
      spawn_blocking(move || {
        // An address with TLS can't open without any certificate.
        limentin_acme::fill_in(&config)?;
        Tls::load(&config, before.as_deref())
      })
      .await
      .map_err(|error| error.to_string())??
    };
    let pools = Pools::new(&config, &tls, before.map(|before| &before.pools)).await?;
    let mut backends = HashMap::new();
    for pool in &config.pools {
      let Some(dial) = pools.get(&pool.name).map(|pool| pool.dial()) else {
        continue;
      };
      let known = before
        .and_then(|before| before.backends.get(&pool.name))
        .filter(|backends| backends.fits(dial));
      let backend = known.map_or_else(|| Backends::new(dial.clone()), Clone::clone);
      backends.insert(pool.name.clone(), backend);
    }
    let counters = config
      .virtual_servers
      .iter()
      .map(|server| {
        let counters = before
          .and_then(|before| before.counters.get(&server.name))
          .map_or_else(|| Arc::new(Counters::new()), Arc::clone);
        (server.name.clone(), counters)
      })
      .collect();
    let mut outdated = HashMap::new();
    for address in config.listeners.iter().map(|listener| listener.address) {
      let Some(now) = tls.get(address) else {
        continue;
      };
      let known = before
        .filter(|before| {
          let then = before.tls.get(address);
          then.is_some_and(|then| now.has_demands_of(then))
        })
        .and_then(|before| before.outdated.get(&address).cloned());
      outdated.insert(address, known.unwrap_or_else(|| watch::Sender::new(false)));
    }
    Ok(Self {
      config,
      tls: Arc::new(tls),
      pools,
      backends,
      counters,
      outdated,
    })
  }

  /// Turns true when a connection that starts now has to end.
  pub fn outdated(&self, address: SocketAddr) -> Option<watch::Receiver<bool>> {
    self.outdated.get(&address).map(watch::Sender::subscribe)
  }

  /// Ends the connections that `next` might not let in.
  pub fn make_way_for(&self, next: &Self) {
    for (address, outdated) in &self.outdated {
      let stays = next.outdated.get(address);
      if !stays.is_some_and(|stays| stays.same_channel(outdated)) {
        outdated.send_replace(true);
      }
    }
  }

  pub fn backends(&self, pool: &Name) -> Option<&Backends<Body>> {
    self.backends.get(pool)
  }

  pub fn counters(&self, server: &Name) -> Option<&Arc<Counters>> {
    self.counters.get(server)
  }
}
