use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use http::uri::Authority;
use limentin_base::{Name, log};
use limentin_config::{self as config, Config};
use limentin_tls::Tls;
use tokio::net::lookup_host;
use tokio::time::{sleep, timeout};

use crate::dial::{Dial, Http3};
use crate::member::{Member, State, Task};
use crate::pool::{Pool, PoolStatus, Shared};
use crate::sticky::Secret;

/// For the system to find the addresses of a name.
const LOOKUP: Duration = Duration::from_secs(5);

/// The pools of one config, by name.
pub struct Pools {
  pools: HashMap<Name, Arc<Pool>>,
  secret: Secret,
  _lookups: Vec<Task>,
}

type Found = HashMap<Authority, Vec<SocketAddr>>;

impl Pools {
  /// `http3` finds what asks a pool over HTTP/3. Without a file for the cookie secret, `shared` is
  /// it, if there is one. Servers and pools that were there before keep their health, counters and
  /// clients.
  ///
  /// # Errors
  /// When the file with the cookie secret can't be used.
  pub async fn new(
    config: &Config,
    tls: &Tls,
    before: Option<&Self>,
    shared: Option<[u8; 32]>,
    http3: impl Fn(&Name) -> Option<Http3>,
  ) -> Result<Self, String> {
    let secret = match (&config.cookie_secret_file, shared, before) {
      (None, Some(shared), _) => Secret::from(shared),
      (None, None, Some(before)) => before.secret.clone(),
      (file, ..) => Secret::load(file.as_deref())?,
    };
    let mut pools = HashMap::new();
    let mut lookups = Vec::new();
    for pool in &config.pools {
      let dial = Dial {
        tls: tls.backend(&pool.name).cloned(),
        http2: pool.http2,
        source: pool.source.clone(),
        timeout: config.limits.connect_timeout,
        http3: http3(&pool.name),
      };
      let config = pool;
      let old = before.and_then(|before| before.get(&config.name));
      let known = old.map(|old| addresses(&old.members())).unwrap_or_default();
      let found = look_up(config, known).await;
      let old_members = old.map(|old| old.members()).unwrap_or_default();
      let members = members(config, &found, &old_members, &secret);
      let shared = old.map_or_else(|| Arc::new(Shared::new()), |old| old.shared());
      let pool = Arc::new(Pool::new(config.clone(), dial, shared, members));
      if config.servers.iter().any(|server| fixed(server).is_none()) {
        let task = tokio::spawn(look_up_again_and_again(
          Arc::downgrade(&pool),
          secret.clone(),
          config.resolve_every,
        ));
        lookups.push(Task(task.abort_handle()));
      }
      pools.insert(config.name.clone(), pool);
    }
    Ok(Self {
      pools,
      secret,
      _lookups: lookups,
    })
  }

  /// Starts the checks of new servers and those that changed. Not part of [`Pools::new`], because
  /// a config that is refused in the end must not change anything.
  pub fn start_checks(&self) {
    for pool in self.pools.values() {
      start_checks(pool);
    }
  }

  #[must_use]
  pub fn get(&self, pool: &Name) -> Option<&Arc<Pool>> {
    self.pools.get(pool)
  }

  pub fn all(&self) -> impl Iterator<Item = (&Name, &Arc<Pool>)> {
    self.pools.iter()
  }

  #[must_use]
  pub fn status(&self) -> Vec<PoolStatus> {
    let mut all: Vec<PoolStatus> = self.pools.values().map(|pool| pool.status()).collect();
    all.sort_by(|a, b| a.name.cmp(&b.name));
    all
  }
}

fn start_checks(pool: &Pool) {
  for member in pool.members().iter() {
    member.check_with(&pool.config.name, pool.config.health.as_ref(), &pool.dial);
    member.ask_agent(&pool.config.name, pool.config.agent);
  }
}

/// The address of a server that isn't written as a name.
fn fixed(server: &config::Server) -> Option<SocketAddr> {
  server.address.as_str().parse().ok()
}

fn addresses(members: &[Arc<Member>]) -> Found {
  let mut found = Found::new();
  for member in members {
    found
      .entry(member.server.address.clone())
      .or_default()
      .push(member.address);
  }
  found
}

/// A name that can't be looked up now keeps the addresses it had.
async fn look_up(pool: &config::Pool, known: Found) -> Found {
  let mut found = Found::new();
  for server in &pool.servers {
    let addresses = match fixed(server) {
      Some(address) => vec![address],
      None => match timeout(LOOKUP, lookup_host(server.address.as_str())).await {
        Ok(Ok(addresses)) => addresses.collect(),
        failed => {
          let reason = match failed {
            Ok(Err(error)) => error.to_string(),
            _ => "no answer in time".to_owned(),
          };
          log(&format!(
            "pool {}: could not look up {}: {reason}",
            pool.name, server.address
          ));
          known.get(&server.address).cloned().unwrap_or_default()
        }
      },
    };
    found.insert(server.address.clone(), addresses);
  }
  found
}

fn members(
  pool: &config::Pool,
  found: &Found,
  old: &[Arc<Member>],
  secret: &Secret,
) -> Vec<Arc<Member>> {
  let mut members: Vec<Arc<Member>> = Vec::new();
  for server in &pool.servers {
    let mut addresses = found.get(&server.address).cloned().unwrap_or_default();
    addresses.sort_unstable();
    for address in addresses {
      if members.iter().any(|member| member.address == address) {
        continue;
      }
      let state = old
        .iter()
        .find(|member| member.address == address)
        .map_or_else(
          || Arc::new(State::new()),
          |member| Arc::clone(&member.state),
        );
      members.push(Arc::new(Member::new(
        &pool.name, server, address, secret, state,
      )));
    }
  }
  members
}

async fn look_up_again_and_again(pool: Weak<Pool>, secret: Secret, every: Duration) {
  loop {
    sleep(every).await;
    let Some(pool) = pool.upgrade() else {
      return;
    };
    let old = pool.members();
    let known = addresses(&old);
    let found = look_up(&pool.config, known).await;
    let new = members(&pool.config, &found, &old, &secret);
    let of = |members: &[Arc<Member>]| -> Vec<SocketAddr> {
      members.iter().map(|member| member.address).collect()
    };
    if of(&new) != of(&old) {
      let labels: Vec<_> = new.iter().map(|member| member.label.as_str()).collect();
      log(&format!(
        "pool {}: the servers are now {}",
        pool.config.name,
        labels.join(", ")
      ));
      pool.replace(new);
      start_checks(&pool);
    }
  }
}
