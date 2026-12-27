//! What the lane for ordinary requests gets from the gateway.

use std::borrow::Cow;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt;
use limentin_base::Name;
use limentin_config::{Config, Field};
use limentin_files::Folder;
use limentin_lane::{
  Again, Between, House, Known, Limits, Now, Outcome, Plan, Rooms, pass_one, serve,
};
use limentin_limits::{Limiters, caps};
use limentin_message::{Head, ToClient, WantsWebSocket, answer};
use limentin_observe::{Logs, Requests};
use limentin_upstream::{Pool, Wires};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::facts::look_up;
use crate::forward::Ends;
use crate::gateway::Gateway;
use crate::listen::respond;
use crate::reply::{Failure, Silence};
use crate::snapshot::Snapshot;

impl House for Gateway {
  fn rooms(&self) -> Arc<Now> {
    self.rooms.get()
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

  fn folder(&self, path: &Path) -> Option<&Arc<Folder>> {
    self.folder(path)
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

pub fn between(ends: &Ends) -> Between<'_> {
  let client = ends.client.ip().to_canonical();
  Between {
    listen: ends.listen,
    local: ends.local,
    client: SocketAddr::new(client, ends.client.port()),
    client_text: client.to_string(),
    private_link: ends.private_link.as_deref(),
    tls: ends.tls.as_ref(),
    alt_svc: ends.alt_svc.as_ref(),
  }
}

/// Answers the requests of a connection until one isn't ordinary. That one comes back.
pub async fn go<S>(stream: S, limits: Limits, gateway: &Gateway, ends: &Ends) -> Option<Again<S>>
where
  S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
  let leave = ends.have_to_leave();
  match serve(stream, gateway, &between(ends), limits, leave).await {
    Outcome::Over => None,
    Outcome::Unusual(again) => Some(again),
  }
}

/// Answers one request of a connection that can have many. If it isn't ordinary, it leaves the lane.
pub async fn go_one<T: ToClient>(
  head: Head,
  stream: T,
  idle: Duration,
  gateway: &Arc<Gateway>,
  ends: &Arc<Ends>,
  between: &Between<'_>,
) {
  if let Some((head, stream)) = pass_one(head, stream, &**gateway, between).await {
    Box::pin(go_beside(head, stream, idle, gateway, ends)).await;
  }
}

async fn go_beside<T: ToClient>(
  head: Head,
  mut stream: T,
  idle: Duration,
  gateway: &Arc<Gateway>,
  ends: &Arc<Ends>,
) {
  let (method, body) = (head.method.clone(), stream.body());
  if head.expects_go_ahead() && stream.head(100, std::iter::empty(), false).is_err() {
    return;
  }
  let Ok(mut request) = head.into_request(T::VERSION, body.boxed_unsync()) else {
    let refused = Failure::bad_request("the request is not valid").into_reply(false);
    let _ = answer(&mut stream, refused.response, &method, idle).await;
    return;
  };
  let wants_websocket = request.extensions_mut().remove::<WantsWebSocket>();
  if wants_websocket.is_some() {
    let websocket = hyper::ext::Protocol::from_static("websocket");
    request.extensions_mut().insert(websocket);
  }
  // The connection knows itself what is still open.
  let response = respond(gateway, Arc::clone(ends), request, Arc::new(()));
  let response = tokio::select! {
    response = response => response,
    () = poll_fn(|cx| stream.poll_left(cx)) => return,
  };
  if response.extensions().get::<Silence>().is_none() {
    // A client that is gone is no trouble.
    let _ = answer(&mut stream, response, &method, idle).await;
  }
}

/// Answers all requests of an HTTP/2 connection.
pub async fn go_http2<S>(
  stream: S,
  limits: &limentin_config::Limits,
  gateway: Arc<Gateway>,
  ends: Ends,
) where
  S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let ends = Arc::new(ends);
  let limits = limentin_http2::Limits {
    head: limits.header_timeout,
    idle: limits.idle_timeout,
  };
  let (leave, between) = (ends.have_to_leave(), between(&ends));
  let answer = |head, stream| go_one(head, stream, limits.idle, &gateway, &ends, &between);
  limentin_http2::serve(stream, limits, leave, answer).await;
}
