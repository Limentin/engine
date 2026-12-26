use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::pin;
use std::time::{Duration, Instant};

use http::request::Parts;
use http::uri::PathAndQuery;
use http::{HeaderValue, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use limentin_base::log;
use limentin_client::resolve;
use limentin_http::{
  Body, Forwarded, Progress, Untouched, hold, limit_idle, remove_connection_headers,
  set_forwarded_headers, track,
};
use limentin_upstream::{Ask, Pool, SendError, Taken};
use tokio::time::timeout;

use crate::caps;
use crate::snapshot::Snapshot;

/// Why the gateway answers itself.
struct Failure(StatusCode, String);

/// The two ends of a client connection.
#[derive(Clone, Copy)]
pub struct Ends {
  /// The address in the config, which finds the virtual servers.
  pub listen: SocketAddr,
  /// What the client connected to.
  pub local: SocketAddr,
  /// The other end, or whom it speaks for by the PROXY protocol.
  pub client: SocketAddr,
}

pub async fn answer(
  snapshot: &Snapshot,
  ends: Ends,
  request: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
  Ok(
    forward(snapshot, ends, request)
      .await
      .unwrap_or_else(|failure| own_answer(&failure)),
  )
}

fn own_answer(Failure(status, text): &Failure) -> Response<Body> {
  let mut response = Response::new(
    Full::from(format!("{text}\n"))
      .map_err(|e| match e {})
      .boxed_unsync(),
  );
  *response.status_mut() = *status;
  let headers = response.headers_mut();
  headers.insert(
    header::CONTENT_TYPE,
    HeaderValue::from_static("text/plain; charset=utf-8"),
  );
  if *status == StatusCode::BAD_REQUEST {
    // Whatever follows a request we don't understand isn't read as another request.
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
  }
  response
}

async fn forward(
  snapshot: &Snapshot,
  ends: Ends,
  request: Request<Incoming>,
) -> Result<Response<Body>, Failure> {
  let (mut parts, body) = request.into_parts();
  let target = limentin_request::read(&parts)
    .map_err(|refusal| Failure(StatusCode::BAD_REQUEST, refusal.to_string()))?;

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

  let client = resolve(
    ends.client.ip(),
    &parts.headers,
    &snapshot.config.trusted_proxies,
  );
  prepare(&mut parts, &target.host, &client);
  let (body, progress) = track::<Incoming>(body);
  let exchange = Exchange {
    snapshot,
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
  let (response, taken) = exchange.run(ask, nobody).await?;

  let (mut parts, body) = response.into_parts();
  remove_connection_headers(&mut parts.headers);
  parts.version = Version::HTTP_11;
  parts.extensions.clear();
  pool.learn(&taken, &parts.headers);
  if let Some(cookie) = &taken.set_cookie {
    parts.headers.append(header::SET_COOKIE, cookie.clone());
  }
  let body = limit_idle::<Incoming>(body, snapshot.config.limits.idle_timeout);
  // The request counts until its answer is through.
  Ok(Response::from_parts(parts, hold(body, (taken, inside))))
}

/// Turns the head of a request into what the backend gets.
fn prepare(parts: &mut Parts, host: &str, client: &limentin_client::Client) {
  if !parts.headers.contains_key(header::HOST)
    && let Ok(host) = HeaderValue::from_str(host)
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
    scheme: "http",
    trusted: client.trusted,
  };
  set_forwarded_headers(&mut parts.headers, &forwarded);
  parts.version = Version::HTTP_11;
  // Tells hyper that this isn't a request it received, but one to write from scratch.
  parts.extensions.clear();
}

/// One request on its way to the servers of a pool, until one of them answers.
struct Exchange<'a> {
  snapshot: &'a Snapshot,
  pool: &'a Pool,
  parts: &'a Parts,
  path: &'a PathAndQuery,
  body: Untouched,
  progress: Progress,
  client: SocketAddr,
  local: SocketAddr,
}

type Answer = (Response<Incoming>, Taken);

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
      tried.push(taken.address());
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
          taken.failed();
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

  async fn try_once(&self, taken: &Taken) -> Result<Response<Incoming>, Trouble> {
    let Some(body) = self.body.body() else {
      return Err(Trouble::Silent);
    };
    let request = Request::from_parts(self.parts.clone(), body);
    let (server, path) = (taken.address(), self.path.clone());
    let backends = &self.snapshot.backends;
    let send = async {
      match self.pool.send_proxy_protocol() {
        Some(version) => {
          let first = limentin_client::write_header(version, self.client, self.local);
          backends.send_after(&first, request, server, path).await
        }
        None => backends.send(request, server, path).await,
      }
    };
    let response = self
      .in_time(send, self.snapshot.config.limits.idle_timeout)
      .await?;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
      return Err(Trouble::Switched);
    }
    Ok(response)
  }

  /// A long upload may take its time, as long as it moves.
  async fn in_time(
    &self,
    send: impl Future<Output = Result<Response<Incoming>, SendError>>,
    idle: Duration,
  ) -> Result<Response<Incoming>, Trouble> {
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
