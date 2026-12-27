//! What the lane for ordinary requests gets from the gateway.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;

use limentin_base::Name;
use limentin_config::{Config, Field};
use limentin_lane::{Again, Between, House, Known, Limits, Outcome, Plan, Rooms, serve};
use limentin_limits::{Limiters, caps};
use limentin_observe::{Logs, Requests};
use limentin_upstream::{Pool, Wires};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::facts::look_up;
use crate::forward::Ends;
use crate::gateway::Gateway;
use crate::snapshot::Snapshot;

impl House for Gateway {
  fn rooms(&self) -> Arc<dyn Rooms> {
    self.snapshot()
  }

  fn is_leaving(&self) -> bool {
    self.is_leaving()
  }
}

impl Rooms for Snapshot {
  fn config(&self) -> &Config {
    &self.config
  }

  fn plan(&self) -> &Plan {
    &self.plan
  }

  fn is_closed(&self, address: SocketAddr) -> bool {
    !self.observer.captures.is_empty() || self.proxies.at(address).is_some()
  }

  fn pool(&self, name: &Name) -> Option<(&Pool, &Arc<Wires>)> {
    Some((self.pools.get(name)?, &self.backend(name)?.wires))
  }

  fn counters(&self, server: &Name) -> Option<&Arc<caps::Counters>> {
    self.counters(server)
  }

  fn numbers(&self, server: &Name) -> Option<&Requests> {
    self.observer.numbers(server)
  }

  fn limiters(&self) -> &Limiters {
    &self.limiters
  }

  fn logs(&self) -> &Logs {
    &self.observer.logs
  }

  fn count(&self, counter: &Name, facts: &Known<'_>) {
    self.counts.count_for(&self.config.counters, counter, facts);
  }

  fn look_up<'a>(&'a self, field: &Field, facts: &Known<'_>) -> Option<Cow<'a, str>> {
    look_up(self, field, facts)
  }
}

/// Answers the requests of a connection until one isn't ordinary. That one comes back.
pub async fn go<S>(stream: S, limits: Limits, gateway: &Gateway, ends: &Ends) -> Option<Again<S>>
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let client = ends.client.ip().to_canonical();
  let between = Between {
    listen: ends.listen,
    local: ends.local,
    client: SocketAddr::new(client, ends.client.port()),
    client_text: client.to_string(),
    private_link: ends.private_link.as_deref(),
    tls: ends.tls.as_ref(),
    alt_svc: ends.alt_svc.as_ref(),
  };
  match serve(stream, gateway, &between, limits, ends.have_to_leave()).await {
    Outcome::Over => None,
    Outcome::Unusual(again) => Some(again),
  }
}
