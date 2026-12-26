use std::collections::HashMap;
use std::sync::Arc;

use limentin_base::Name;
use limentin_config::Config;
use limentin_http::Body;
use limentin_tls::Tls;
use limentin_upstream::{Backends, Pools};
use tokio::task::spawn_blocking;

use crate::caps::Counters;

/// One config and everything made from it. A request keeps the snapshot it started with.
pub struct Snapshot {
  pub config: Config,
  pub tls: Arc<Tls>,
  pub pools: Pools,
  backends: HashMap<Name, Backends<Body>>,
  counters: HashMap<Name, Arc<Counters>>,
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
    Ok(Self {
      config,
      tls: Arc::new(tls),
      pools,
      backends,
      counters,
    })
  }

  pub fn backends(&self, pool: &Name) -> Option<&Backends<Body>> {
    self.backends.get(pool)
  }

  pub fn counters(&self, server: &Name) -> Option<&Arc<Counters>> {
    self.counters.get(server)
  }
}
