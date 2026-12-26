//! What forward proxies get from the gateway, and how their clients come to them.

use std::borrow::Cow;
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::Duration;

use http::{Request, Response};
use limentin_access::{Access, Passwords};
use limentin_config::{Config, Field};
use limentin_http::Body;
use limentin_limits::Limiters;
use limentin_tunnels::{Caller, ForwardProxies, House, Leave, Proxy, Rooms, Seen, Visit};
use tokio::net::TcpStream;
use tokio::time::sleep;

use crate::facts::look_up;
use crate::forward::{Ends, Guard};
use crate::gateway::Gateway;
use crate::snapshot::Snapshot;

impl Rooms for Snapshot {
  fn config(&self) -> &Config {
    &self.config
  }

  fn proxies(&self) -> &ForwardProxies {
    &self.proxies
  }

  fn access(&self) -> &Access {
    &self.access
  }

  fn passwords(&self, file: &Path) -> Option<&Passwords> {
    self.passwords(file)
  }

  fn limiters(&self) -> &Limiters {
    &self.limiters
  }

  fn counts(&self) -> &limentin_limits::Counters {
    &self.counts
  }

  fn look_up(&self, field: &Field, facts: &Seen<'_>) -> Option<Cow<'_, str>> {
    look_up(self, field, facts)
  }

  fn is_over(&self, visit: &Visit) {
    let observer = &self.observer;
    let seen = Seen { visit, rooms: self };
    if !observer.logs.is_empty() {
      observer.logs.write(&seen, Some(visit.name()));
    }
    if !observer.captures.is_empty() {
      observer.captures.show(&seen, |_| visit.picture());
    }
  }
}

struct Latest(Weak<Gateway>);

impl House for Latest {
  fn rooms(&self) -> Option<Arc<dyn Rooms>> {
    Some(self.0.upgrade()?.snapshot())
  }
}

fn house(snapshot: &Snapshot) -> Arc<dyn House> {
  let gateway = snapshot.gateway.get().cloned();
  Arc::new(Latest(gateway.unwrap_or_default()))
}

fn caller(ends: &Ends) -> Caller {
  Caller {
    listen: ends.listen,
    local: ends.local,
    client: ends.client,
    private_link: ends.private_link.clone(),
    tls: ends.tls.clone(),
  }
}

/// A browser never ends its tunnels by itself, so they get a part of the time that is left when the
/// address closes. Clients that may no longer come in leave at once.
fn leave(ends: &Ends, shutdown: Duration) -> Leave {
  let (outdated, have_to_leave) = (ends.is_outdated(), ends.have_to_leave());
  Box::pin(async move {
    tokio::select! {
      () = outdated => {}
      () = async { have_to_leave.await; sleep(shutdown / 3).await } => {}
    }
  })
}

/// The answer of the forward proxy on this address.
pub async fn answer(
  snapshot: &Snapshot,
  proxy: &Arc<Proxy>,
  ends: Arc<Ends>,
  request: Request<Body>,
  guard: Guard,
) -> Response<Body> {
  let leave = leave(&ends, snapshot.config.limits.shutdown_timeout);
  let (caller, house) = (caller(&ends), house(snapshot));
  let guard = Arc::new((ends, guard));
  limentin_tunnels::answer(proxy, house, caller, request, guard, leave).await
}

/// A connection that may not speak HTTP. It comes back if it does.
pub async fn let_in(
  stream: TcpStream,
  snapshot: Arc<Snapshot>,
  proxy: Arc<Proxy>,
  ends: &Ends,
) -> Result<Option<TcpStream>, String> {
  let limits = &snapshot.config.limits;
  let (limit, leave) = (limits.header_timeout, leave(ends, limits.shutdown_timeout));
  let (caller, house) = (caller(ends), house(&snapshot));
  // The connection may live long. It must not keep an old config alive.
  drop(snapshot);
  let guard = Arc::clone(&ends.held);
  limentin_tunnels::let_in(stream, &proxy, house, caller, guard, leave, limit).await
}
