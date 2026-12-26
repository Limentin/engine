//! The backends: pools of servers, and the connections to them.

use std::collections::HashMap;
use std::error::Error;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{Request, Response, Uri};
use http_body::Body;
use hyper::body::Incoming;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::{Client, Error as ClientError};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use limentin_base::Name;
use limentin_config::{Limits, Pool};

/// How long an unused connection to a backend stays open, and how many of them per server.
const KEEP_UNUSED: Duration = Duration::from_secs(30);
const MOST_UNUSED: usize = 64;

/// The pools of one config, by name.
pub struct Pools(HashMap<Name, Servers>);

struct Servers {
  addresses: Vec<Authority>,
  next: AtomicUsize,
}

impl Pools {
  #[must_use]
  pub fn new(pools: &[Pool]) -> Self {
    let servers = |pool: &Pool| Servers {
      addresses: pool.servers.clone(),
      next: AtomicUsize::new(0),
    };
    Self(
      pools
        .iter()
        .map(|pool| (pool.name.clone(), servers(pool)))
        .collect(),
    )
  }

  /// The servers of a pool take turns.
  #[must_use]
  pub fn pick(&self, pool: &Name) -> Option<&Authority> {
    let servers = self.0.get(pool)?;
    let turn = servers.next.fetch_add(1, Ordering::Relaxed);
    servers
      .addresses
      .get(turn.checked_rem(servers.addresses.len())?)
  }
}

/// Sends requests to backends over HTTP/1, and keeps connections for the next ones.
#[derive(Clone)]
pub struct Backends<B>(Client<HttpConnector, B>);

impl<B> Backends<B>
where
  B: Body<Data = Bytes> + Send + Unpin + 'static,
  B::Error: Into<Box<dyn Error + Send + Sync>>,
{
  #[must_use]
  pub fn new(limits: &Limits) -> Self {
    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(limits.connect_timeout));
    connector.set_nodelay(true);
    let client = Client::builder(TokioExecutor::new())
      .pool_timer(TokioTimer::new())
      .pool_idle_timeout(KEEP_UNUSED)
      .pool_max_idle_per_host(MOST_UNUSED)
      .build(connector);
    Self(client)
  }

  /// # Errors
  /// When the backend can't be reached, or breaks the connection before it answers.
  pub async fn send(
    &self,
    mut request: Request<B>,
    server: &Authority,
    path: PathAndQuery,
  ) -> Result<Response<Incoming>, SendError> {
    let uri = Uri::builder()
      .scheme(Scheme::HTTP)
      .authority(server.clone())
      .path_and_query(path);
    *request.uri_mut() = uri.build().map_err(SendError::Address)?;
    self.0.request(request).await.map_err(SendError::Backend)
  }
}

#[derive(Debug)]
pub enum SendError {
  Address(http::Error),
  Backend(ClientError),
}

impl std::fmt::Display for SendError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    // The first error only says that something failed, the last one says what.
    let mut error: &dyn Error = match self {
      Self::Address(error) => error,
      Self::Backend(error) => error,
    };
    while let Some(source) = error.source() {
      error = source;
    }
    write!(f, "{error}")
  }
}

impl Error for SendError {}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn servers_take_turns() {
    let name = Name::try_from("p").expect("a name");
    let servers = ["a:1", "b:1"]
      .map(|server| server.parse().expect("a server"))
      .to_vec();
    let pools = Pools::new(&[Pool {
      name: name.clone(),
      servers,
    }]);
    let picked: Vec<_> = (0..3)
      .filter_map(|_| pools.pick(&name))
      .map(Authority::as_str)
      .collect();
    assert_eq!(picked, ["a:1", "b:1", "a:1"]);
    assert!(pools.pick(&Name::try_from("q").expect("a name")).is_none());
  }
}
