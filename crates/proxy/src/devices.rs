//! What connected devices get from the gateway, and how they come to it: on an address of their
//! own, or over the WebSocket of a route.

use std::borrow::Cow;
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use hyper_util::rt::TokioIo;
use limentin_access::{Access, Passwords};
use limentin_base::Name;
use limentin_client::end_tls;
use limentin_config::{Config, Field};
use limentin_devices::{Caller, House, Leave, Rooms, Seen, Service, Visit as Device, serve};
use limentin_http::{Asked, full, open_websocket, tunnel};
use limentin_limits::Limiters;
use limentin_mqtt::accept_websocket;
use limentin_upstream::Pools;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::sleep;

use crate::facts::look_up;
use crate::forward::{ClientOfWebSocket, Ends};
use crate::gateway::Gateway;
use crate::reply::{Failure, Reply};
use crate::snapshot::Snapshot;
use crate::visit::{Visit, address_of_client};

impl Rooms for Snapshot {
  fn config(&self) -> &Config {
    &self.config
  }

  fn pools(&self) -> &Pools {
    &self.pools
  }

  fn access(&self) -> &Access {
    &self.access
  }

  fn passwords(&self, file: &Path) -> Option<&Passwords> {
    self.passwords(file)
  }

  fn secret(&self, file: &Path) -> Option<Bytes> {
    self.answer_file(file)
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

  fn is_over(&self, visit: &Device) {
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

/// When an address closes, its devices leave one after the other. Those that may no longer come in
/// leave at once.
fn leave(ends: &Ends, shutdown: Duration) -> Leave {
  let (outdated, have_to_leave) = (ends.is_outdated(), ends.have_to_leave());
  let part = fastrand::f64() * 0.8;
  Box::pin(async move {
    tokio::select! {
      () = outdated => {}
      () = async { have_to_leave.await; sleep(shutdown.mul_f64(part)).await } => {}
    }
  })
}

fn caller(ends: &Ends, protocol: &'static str) -> Caller {
  Caller {
    local: ends.local,
    client: ends.client,
    private_link: ends.private_link.clone(),
    tls: ends.tls.clone(),
    protocol,
  }
}

/// A connection to an address for devices.
pub async fn let_in(
  stream: TcpStream,
  snapshot: Arc<Snapshot>,
  service: Arc<Service>,
  mut ends: Ends,
) -> Result<(), String> {
  // Before the handshake, which costs more than all the rest.
  let Some(_inside) = service.enter() else {
    return Ok(());
  };
  let limits = snapshot.config.limits.clone();
  let house = house(&snapshot);
  let tls = snapshot.tls.get(ends.listen).cloned();
  // The device may stay long. It must not keep an old config alive.
  drop(snapshot);
  let (leave, patience) = (leave(&ends, limits.shutdown_timeout), limits.header_timeout);
  let Some(tls) = tls else {
    let caller = caller(&ends, "mqtt");
    serve(stream, service, house, caller, leave, patience).await;
    return Ok(());
  };
  let ended = end_tls(stream, Arc::clone(&tls.config), &tls, patience);
  let (stream, facts) = Box::pin(ended).await?;
  ends.tls = Some(facts);
  let caller = caller(&ends, "mqtt");
  serve(stream, service, house, caller, leave, patience).await;
  Ok(())
}

/// Serves a device that came with a request.
pub fn open(
  visit: &mut Visit<'_>,
  name: &Name,
  websocket: Option<(Asked, ClientOfWebSocket)>,
) -> Result<Reply, Failure> {
  let failure = |status, text| Failure::new(status, text);
  let snapshot = visit.snapshot;
  let service = snapshot
    .devices
    .named(name)
    .filter(|one| one.config.enabled);
  let service = service.ok_or(failure(StatusCode::NOT_FOUND, "no devices come here"))?;
  let text = "only a WebSocket with the protocol mqtt can come here";
  let yes = websocket.and_then(|(asked, client)| {
    let yes = open_websocket(asked, &visit.known.headers, "mqtt")?;
    Some((yes, client))
  });
  let (yes, client) = yes.ok_or(failure(StatusCode::UPGRADE_REQUIRED, text))?;
  let inside = service.enter();
  let inside = inside.ok_or(failure(StatusCode::TOO_MANY_REQUESTS, "too many devices"))?;
  let ends = &visit.known.ends;
  let limits = &snapshot.config.limits;
  let (leave, patience) = (leave(ends, limits.shutdown_timeout), limits.header_timeout);
  let mut caller = caller(ends, "websocket");
  caller.client = address_of_client(visit.known.client, ends.client);
  let (service, house) = (Arc::clone(service), house(snapshot));
  let (lives, until) = oneshot::channel();
  let guards = std::mem::take(&mut visit.guards);
  let held = (lives, inside, Arc::clone(&ends.held), guards);
  let mut response = yes.map(|()| full(""));
  match client {
    ClientOfWebSocket::Bodies(body) => {
      let (client, body) = tunnel(body);
      *response.body_mut() = body;
      tokio::spawn(async move {
        carry(client, service, house, caller, leave, patience).await;
        drop(held);
      });
    }
    ClientOfWebSocket::Upgrade(upgrade) => {
      tokio::spawn(async move {
        if let Ok(client) = upgrade.await {
          let client = TokioIo::new(client);
          carry(client, service, house, caller, leave, patience).await;
        }
        drop(held);
      });
    }
  }
  Ok(Reply {
    switched: true,
    lives: Some(until),
    ..Reply::own(response)
  })
}

async fn carry(
  client: impl AsyncRead + AsyncWrite,
  service: Arc<Service>,
  house: Arc<dyn House>,
  caller: Caller,
  leave: Leave,
  patience: Duration,
) {
  let (inside, frames) = accept_websocket(client);
  let serve = serve(inside, service, house, caller, leave, patience);
  // The frames end when the device does, and the other way round.
  tokio::join!(Box::pin(serve), frames);
}
