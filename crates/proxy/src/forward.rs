use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::pin;

use http::{HeaderValue, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use limentin_base::log;
use limentin_config::Config;
use limentin_http::{Body, limit_idle, remove_connection_headers, set_forwarded_headers, track};
use limentin_upstream::{Backends, Pools};
use tokio::time::timeout;

/// One config and everything made from it. A request keeps the snapshot it started with.
pub struct Snapshot {
  pub config: Config,
  pub pools: Pools,
  pub backends: Backends<Body>,
}

/// Why the gateway answers itself.
struct Failure(StatusCode, String);

pub async fn answer(
  snapshot: &Snapshot,
  listen: SocketAddr,
  client: SocketAddr,
  request: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
  Ok(
    forward(snapshot, listen, client, request)
      .await
      .unwrap_or_else(|Failure(status, text)| {
        let mut response = Response::new(
          Full::from(text + "\n")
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
      }),
  )
}

async fn forward(
  snapshot: &Snapshot,
  listen: SocketAddr,
  client: SocketAddr,
  request: Request<Incoming>,
) -> Result<Response<Body>, Failure> {
  let (mut parts, body) = request.into_parts();
  let target = limentin_request::read(&parts)
    .map_err(|refusal| Failure(StatusCode::BAD_REQUEST, refusal.to_string()))?;

  let nothing = || Failure(StatusCode::NOT_FOUND, "nothing is served here".to_owned());
  let servers = &snapshot.config.virtual_servers;
  let server =
    limentin_rules::select_virtual_server(servers, listen, &target.host).ok_or_else(nothing)?;
  let route = limentin_rules::select_route(server, &target.path).ok_or_else(nothing)?;
  let path = limentin_rules::rewrite(route, &target.path, target.query.as_deref())
    .ok_or_else(|| Failure(StatusCode::BAD_REQUEST, "the path is not valid".to_owned()))?;
  let backend = snapshot.pools.pick(&route.pool).ok_or_else(nothing)?;

  if !parts.headers.contains_key(header::HOST)
    && let Ok(host) = HeaderValue::from_str(&target.host)
  {
    parts.headers.insert(header::HOST, host);
  }
  remove_connection_headers(&mut parts.headers);
  // The client got its "100 Continue" from us.
  parts.headers.remove(header::EXPECT);
  set_forwarded_headers(&mut parts.headers, client.ip(), "http");
  parts.version = Version::HTTP_11;
  // Tells hyper that this isn't a request it received, but one to write from scratch.
  parts.extensions.clear();

  let idle = snapshot.config.limits.idle_timeout;
  let (body, progress) = track::<Incoming>(body);
  let mut sent = pin!(
    snapshot
      .backends
      .send(Request::from_parts(parts, body), backend, path)
  );
  // A long upload may take its time, as long as it moves.
  let answer = loop {
    match timeout(idle, &mut sent).await {
      Ok(answer) => break answer,
      Err(_) if progress.since_last_look() => {}
      Err(_) => {
        log(&format!(
          "pool {}: {backend} did not answer in time",
          route.pool
        ));
        return Err(Failure(
          StatusCode::GATEWAY_TIMEOUT,
          "the backend did not answer".to_owned(),
        ));
      }
    }
  };
  let bad_gateway = || {
    Failure(
      StatusCode::BAD_GATEWAY,
      "the backend could not answer".to_owned(),
    )
  };
  let response = answer.map_err(|error| {
    log(&format!("pool {}: {backend}: {error}", route.pool));
    bad_gateway()
  })?;
  // We never asked to switch to another protocol.
  if response.status() == StatusCode::SWITCHING_PROTOCOLS {
    return Err(bad_gateway());
  }

  let (mut parts, body) = response.into_parts();
  remove_connection_headers(&mut parts.headers);
  parts.version = Version::HTTP_11;
  parts.extensions.clear();
  Ok(Response::from_parts(
    parts,
    limit_idle::<Incoming>(body, idle),
  ))
}
