use std::any::Any;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use bytes::Bytes;
use http::request::Parts;
use http::uri::PathAndQuery;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use limentin_base::log;
use limentin_client::resolve;
use limentin_http::{
  Body, Forwarded, Progress, Untouched, accept_websocket, ask_for_websocket, asks_for_websocket,
  carry_websocket, end_grpc_at, grpc_refusal, grpc_timeout, hold, is_grpc, join_cookies,
  limit_idle, remove_connection_headers, set_forwarded_headers, track,
};
use limentin_tls::Certificate;
use limentin_upstream::{Ask, Backends, Pool, Purpose, SendError, Taken};
use tokio::sync::watch;
use tokio::time::{timeout, timeout_at};

use crate::caps;
use crate::listen::Held;
use crate::snapshot::Snapshot;

const CLIENT_CERT: HeaderName = HeaderName::from_static("client-cert");
const CLIENT_CERT_CHAIN: HeaderName = HeaderName::from_static("client-cert-chain");

/// Why the gateway answers itself.
struct Failure(StatusCode, String);

/// The two ends of a client connection.
pub struct Ends {
  /// The address in the config, which finds the virtual servers.
  pub listen: SocketAddr,
  /// What the client connected to.
  pub local: SocketAddr,
  /// The other end, or whom it speaks for by the PROXY protocol.
  pub client: SocketAddr,
  pub tls: Option<TlsFacts>,
  /// Turns true when the address lets in other clients than before.
  pub outdated: Option<watch::Receiver<bool>>,
  pub held: Arc<Held>,
}

/// What the TLS handshake said about a client.
pub struct TlsFacts {
  /// The host it wanted to reach, lowercase.
  pub host: Option<String>,
  /// The certificates that it may have got for that.
  pub certificates: Vec<Arc<Certificate>>,
  /// Its own certificate, ready for a header.
  pub client: Option<HeaderValue>,
}

/// The value of the `Client-Cert` header (RFC 9440).
pub fn certificate_header(certificate: &[u8]) -> Option<HeaderValue> {
  HeaderValue::from_str(&format!(":{}:", BASE64_STANDARD.encode(certificate))).ok()
}

/// Something that lasts as long as its request.
pub type Guard = Arc<dyn Any + Send + Sync>;

pub async fn answer(
  snapshot: Arc<Snapshot>,
  ends: Arc<Ends>,
  request: Request<Incoming>,
  guard: Guard,
) -> Response<Body> {
  let grpc = is_grpc(request.headers());
  forward(&snapshot, &ends, request, guard)
    .await
    .unwrap_or_else(|Failure(status, text)| {
      if grpc {
        grpc_refusal(status, &text)
      } else {
        own_answer(status, &text)
      }
    })
}

pub fn plain_answer(text: String) -> Response<Body> {
  Response::new(Full::from(text).map_err(|e| match e {}).boxed_unsync())
}

fn own_answer(status: StatusCode, text: &str) -> Response<Body> {
  let mut response = Response::new(
    Full::from(format!("{text}\n"))
      .map_err(|e| match e {})
      .boxed_unsync(),
  );
  *response.status_mut() = status;
  let headers = response.headers_mut();
  headers.insert(
    header::CONTENT_TYPE,
    HeaderValue::from_static("text/plain; charset=utf-8"),
  );
  if status == StatusCode::BAD_REQUEST {
    // Whatever follows a request we don't understand isn't read as another request.
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
  }
  response
}

/// A browser may use one connection for several hosts, but only those that the certificate names.
/// Everything else is a request that was meant for somebody else.
fn belongs_here(tls: &TlsFacts, host: &str) -> bool {
  let Some(asked) = &tls.host else {
    return true;
  };
  asked == host
    || tls
      .certificates
      .iter()
      .any(|certificate| certificate.covers(host))
}

async fn forward(
  snapshot: &Snapshot,
  ends: &Ends,
  mut request: Request<Incoming>,
  guard: Guard,
) -> Result<Response<Body>, Failure> {
  let upgrade = hyper::upgrade::on(&mut request);
  let (mut parts, body) = request.into_parts();
  let websocket = asks_for_websocket(&mut parts);
  let target = limentin_request::read(&parts)
    .map_err(|refusal| Failure(StatusCode::BAD_REQUEST, refusal.to_string()))?;
  if ends
    .tls
    .as_ref()
    .is_some_and(|tls| !belongs_here(tls, &target.host))
  {
    return Err(Failure(
      StatusCode::MISDIRECTED_REQUEST,
      "this connection is for another host".to_owned(),
    ));
  }

  let nothing = || Failure(StatusCode::NOT_FOUND, "nothing is served here".to_owned());
  let servers = &snapshot.config.virtual_servers;
  let server = limentin_rules::select_virtual_server(servers, ends.listen, &target.host)
    .ok_or_else(nothing)?;
  let inside = snapshot
    .counters(&server.name)
    .ok_or_else(nothing)?
    .enter(server, Instant::now())
    .map_err(|full| match full {
      caps::Full::TooMany => Failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "too many requests at the same time".to_owned(),
      ),
      caps::Full::TooFast => Failure(
        StatusCode::TOO_MANY_REQUESTS,
        "too many requests".to_owned(),
      ),
    })?;
  let route = limentin_rules::select_route(server, &target.path).ok_or_else(nothing)?;
  let path = limentin_rules::rewrite(route, &target.path, target.query.as_deref())
    .ok_or_else(|| Failure(StatusCode::BAD_REQUEST, "the path is not valid".to_owned()))?;
  let pool = snapshot.pools.get(&route.pool).ok_or_else(nothing)?;
  let backends = snapshot.backends(&route.pool).ok_or_else(nothing)?;
  let idle = route.idle.unwrap_or(snapshot.config.limits.idle_timeout);

  let client = resolve(
    ends.client.ip(),
    &parts.headers,
    &snapshot.config.trusted_proxies,
  );
  let deadline = is_grpc(&parts.headers)
    .then(|| grpc_timeout(&parts.headers))
    .flatten()
    .and_then(|timeout| tokio::time::Instant::now().checked_add(timeout));
  prepare(&mut parts, &target.host, &client, ends.tls.as_ref());
  let (body, progress) = if websocket.is_some() {
    // What follows belongs to the WebSocket.
    ask_for_websocket(&mut parts.headers);
    track(Empty::<Bytes>::new())
  } else {
    track::<Incoming>(body)
  };
  let exchange = Exchange {
    backends,
    pool,
    parts: &parts,
    path: &path,
    body: Untouched::new(body),
    progress,
    // The port belongs to the address only if nobody named another one.
    client: SocketAddr::new(
      client.address,
      if client.address == ends.client.ip().to_canonical() {
        ends.client.port()
      } else {
        0
      },
    ),
    local: ends.local,
    idle,
    websocket: websocket.is_some(),
  };
  let ask = |tried: &[SocketAddr]| {
    let tried = tried.to_vec();
    let (address, path, headers) = (client.address, &target.path, &parts.headers);
    async move {
      let ask = Ask {
        client: address,
        path,
        headers,
        tried: &tried,
      };
      pool.take(&ask).await
    }
  };
  let nobody = || Failure(server.unavailable.status, server.unavailable.text.clone());
  let run = exchange.run(ask, nobody);
  let (mut response, taken) = match deadline {
    None => run.await?,
    Some(end) => timeout_at(end, run).await.map_err(|_| {
      let text = "the call took longer than the client wants to wait";
      Failure(StatusCode::GATEWAY_TIMEOUT, text.to_owned())
    })??,
  };

  if let (Some(asked), StatusCode::SWITCHING_PROTOCOLS) = (websocket, response.status()) {
    let backend = hyper::upgrade::on(&mut response);
    let mut response = response.map(|_| {
      let nothing = Empty::new().map_err(|never| match never {});
      nothing.boxed_unsync()
    });
    let Some(status) = accept_websocket(asked, response.headers_mut()) else {
      let text = "the backend switched to something else".to_owned();
      return Err(Failure(StatusCode::BAD_GATEWAY, text));
    };
    *response.status_mut() = status;
    response.extensions_mut().clear();
    let held = Arc::clone(&ends.held);
    let have_to_leave = ends.have_to_leave();
    tokio::spawn(async move {
      if let Ok((client, backend)) = tokio::try_join!(upgrade, backend) {
        let (client, backend) = (TokioIo::new(client), TokioIo::new(backend));
        let (stop, stopping) = watch::channel(false);
        let leave = async {
          have_to_leave.await;
          let _ = stop.send(true);
          std::future::pending::<()>().await;
        };
        tokio::select! {
          _ = carry_websocket(client, backend, idle, stopping) => {}
          () = leave => {}
        }
      }
      drop((held, taken, inside, guard));
    });
    return Ok(response);
  }

  let (mut parts, body) = response.into_parts();
  remove_connection_headers(&mut parts.headers);
  parts.version = Version::HTTP_11;
  parts.extensions.clear();
  pool.learn(&taken, &parts.headers);
  if let Some(cookie) = &taken.set_cookie {
    parts.headers.append(header::SET_COOKIE, cookie.clone());
  }
  // The request counts until its answer is through.
  let mut body = hold(limit_idle(body, idle), (taken, inside));
  if let Some(end) = deadline {
    body = end_grpc_at(body, end);
  }
  Ok(Response::from_parts(parts, body))
}

/// Turns the head of a request into what the backend gets.
fn prepare(
  parts: &mut Parts,
  host: &str,
  client: &limentin_client::Client,
  tls: Option<&TlsFacts>,
) {
  join_cookies(&mut parts.headers);
  // HTTP/2 names the host, with its port, in the address of the request.
  let named = parts.uri.authority().map_or(host, |named| named.as_str());
  if !parts.headers.contains_key(header::HOST)
    && let Ok(host) = HeaderValue::from_str(named)
  {
    parts.headers.insert(header::HOST, host);
  }
  remove_connection_headers(&mut parts.headers);
  // The client got its "100 Continue" from us.
  parts.headers.remove(header::EXPECT);
  let asked_for = parts.headers.get(header::HOST).cloned();
  let forwarded = Forwarded {
    client: client.address,
    through: &client.through,
    host: asked_for
      .as_ref()
      .and_then(|host| host.to_str().ok())
      .unwrap_or(host),
    scheme: if tls.is_some() { "https" } else { "http" },
    trusted: client.trusted,
  };
  set_forwarded_headers(&mut parts.headers, &forwarded);
  if !client.trusted {
    parts.headers.remove(CLIENT_CERT);
    parts.headers.remove(CLIENT_CERT_CHAIN);
  }
  if let Some(certificate) = tls.and_then(|tls| tls.client.clone()) {
    parts.headers.insert(CLIENT_CERT, certificate);
  }
  parts.version = Version::HTTP_11;
  // Tells hyper that this isn't a request it received, but one to write from scratch.
  parts.extensions.clear();
}

/// One request on its way to the servers of a pool, until one of them answers.
struct Exchange<'a> {
  backends: &'a Backends<Body>,
  pool: &'a Pool,
  parts: &'a Parts,
  path: &'a PathAndQuery,
  body: Untouched,
  progress: Progress,
  client: SocketAddr,
  local: SocketAddr,
  idle: Duration,
  websocket: bool,
}

type FromBackend = Response<limentin_upstream::Answer<Body>>;
type Answer = (FromBackend, Taken);

enum Trouble {
  Send(SendError),
  Silent,
  /// It answered with a switch to another protocol, which we never asked for.
  Switched,
}

impl Exchange<'_> {
  async fn run<F>(
    &self,
    ask: impl Fn(&[SocketAddr]) -> F,
    nobody: impl Fn() -> Failure,
  ) -> Result<Answer, Failure>
  where
    F: Future<Output = Result<Taken, limentin_upstream::NoServer>>,
  {
    let retry = self.pool.retry();
    let start = Instant::now();
    let mut tried: Vec<SocketAddr> = Vec::new();
    // What the client gets if no other server can do better.
    let mut last: Result<Answer, Failure> = Err(nobody());
    loop {
      let Ok(taken) = ask(&tried).await else {
        return last;
      };
      tried.push(taken.server().address);
      let more = u32::try_from(tried.len()).is_ok_and(|count| count < retry.attempts)
        && start.elapsed() < retry.within;
      let result = self.try_once(&taken).await;
      let untouched = self.body.is_untouched();
      // A request that may have had an effect is never sent twice.
      let repeatable = untouched && self.parts.method.is_idempotent();
      match result {
        Ok(response) => {
          taken.answered();
          let again = more && repeatable && retry.statuses.contains(&response.status());
          if !again {
            return Ok((response, taken));
          }
          last = Ok((response, taken));
        }
        Err(trouble) => {
          if !matches!(&trouble, Trouble::Send(error) if !error.blames_server()) {
            taken.failed();
          }
          let (failure, again) = self.explain(&trouble, &taken, repeatable, untouched);
          if !(more && again) {
            return Err(failure);
          }
          last = Err(failure);
        }
      }
    }
  }

  fn explain(
    &self,
    trouble: &Trouble,
    taken: &Taken,
    repeatable: bool,
    untouched: bool,
  ) -> (Failure, bool) {
    let bad = |text: &str| Failure(StatusCode::BAD_GATEWAY, text.to_owned());
    let (what, failure, again) = match trouble {
      Trouble::Send(error) => (
        error.to_string(),
        bad("the backend could not answer"),
        repeatable || (untouched && error.is_before_sending()),
      ),
      Trouble::Switched => (
        "it switched the protocol without being asked".to_owned(),
        bad("the backend could not answer"),
        false,
      ),
      Trouble::Silent => (
        "no answer in time".to_owned(),
        Failure(
          StatusCode::GATEWAY_TIMEOUT,
          "the backend did not answer".to_owned(),
        ),
        false,
      ),
    };
    log(&format!("{}: {what}", taken.label()));
    (failure, again)
  }

  async fn try_once(&self, taken: &Taken) -> Result<FromBackend, Trouble> {
    let Some(body) = self.body.body() else {
      return Err(Trouble::Silent);
    };
    let request = Request::from_parts(self.parts.clone(), body);
    let server = taken.server();
    let send = async {
      let first = self
        .pool
        .send_proxy_protocol()
        .map(|version| limentin_client::write_header(version, self.client, self.local));
      let purpose = if self.websocket {
        Purpose::Upgrade
      } else {
        Purpose::Requests
      };
      if first.is_none() && !self.websocket {
        return self.backends.send(request, self.path, server).await;
      }
      let first = first.unwrap_or_default();
      self
        .backends
        .send_alone(&first, request, self.path, server, purpose)
        .await
    };
    let response = self.in_time(send, self.idle).await?;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS && !self.websocket {
      return Err(Trouble::Switched);
    }
    Ok(response)
  }

  /// A long upload may take its time, as long as it moves.
  async fn in_time(
    &self,
    send: impl Future<Output = Result<FromBackend, SendError>>,
    idle: Duration,
  ) -> Result<FromBackend, Trouble> {
    let mut send = pin!(send);
    loop {
      match timeout(idle, &mut send).await {
        Ok(answer) => return answer.map_err(Trouble::Send),
        Err(_) if self.progress.since_last_look() => {}
        Err(_) => return Err(Trouble::Silent),
      }
    }
  }
}
