use std::collections::HashMap;
use std::sync::Arc;

use limentin_base::Name;
use limentin_config::Config;
use limentin_http::Body;
use limentin_upstream::{Backends, Pools};

use crate::caps::Counters;

/// One config and everything made from it. A request keeps the snapshot it started with.
pub struct Snapshot {
  pub config: Config,
  pub pools: Pools,
  pub backends: Backends<Body>,
  counters: HashMap<Name, Arc<Counters>>,
}

impl Snapshot {
  /// # Errors
  /// When something outside the config can't be used, such as the file of a secret.
  pub async fn new(config: Config, before: Option<&Self>) -> Result<Self, String> {
    let pools = Pools::new(&config, before.map(|before| &before.pools)).await?;
    let backends = match before {
      Some(before) if before.backends.fits(&config.limits) => before.backends.clone(),
      _ => Backends::new(&config.limits),
    };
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
      pools,
      backends,
      counters,
    })
  }

  pub fn counters(&self, server: &Name) -> Option<&Arc<Counters>> {
    self.counters.get(server)
  }
}
