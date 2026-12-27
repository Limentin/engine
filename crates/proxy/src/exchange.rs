use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::time::{Duration, Instant, SystemTime};

use http::request::Parts;
use http::uri::PathAndQuery;
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body_util::Either;
use limentin_base::{Name, Place};
use limentin_http::{Body, Progress, Untouched, track};
use limentin_observe::{Kind, Span, TraceContext};
use limentin_quic::CallError;
use limentin_upstream::{Ask, Pool, Purpose, Scores, Server, Taken, noted_hash_key, shape_http2};
use tokio::time::{sleep, timeout};

use crate::backend::{Backend, NoReply, Quic};
use crate::record::before_now;
use crate::reply::Failure;
use crate::scripts::Scripts;
use crate::snapshot::Snapshot;
use limentin_observe::Spans;

/// HTTP/3 connections to try for one request.
const MOST_CONNECTIONS: usize = 3;

/// The longest pause between two tries.
const LONGEST_PAUSE: Duration = Duration::from_secs(10);

/// Before the next try, after `tries` of them. A part of it is random, so that many requests that
/// failed together don't come back together.
fn pause(first: Duration, tries: u32) -> Duration {
  let doubled = 1_u32
    .checked_shl(tries.saturating_sub(1))
    .unwrap_or(u32::MAX);
  let longest = first.saturating_mul(doubled).min(LONGEST_PAUSE);
  longest.mul_f64(0.75 + fastrand::f64() / 4.0)
}

/// One request on its way to the servers of a pool, until one of them answers.
pub struct Exchange<'a> {
  backend: &'a Backend,
  pool: &'a Pool,
  parts: &'a Parts,
  path: &'a PathAndQuery,
  body: Untouched,
  progress: Progress,
  way: Way,
  spans: &'a Spans,
  pool_name: Name,
  pub choice: Choice<'a>,
}

/// What is special about a request, for those who know what is in it.
#[derive(Default)]
pub struct Choice<'a> {
  /// Servers that already failed it.
  pub avoid: &'a [Place],
  pub scores: Option<&'a Scores<'a>>,
  /// Whether another server can get it too, although its method doesn't promise that.
  pub is_repeatable: bool,
}

/// Between whom a request travels, and how.
#[derive(Clone, Copy)]
pub struct Way {
  pub client: SocketAddr,
  /// What the client connected to.
  pub local: SocketAddr,
  /// How long a server may stay silent.
  pub idle: Duration,
  /// How long each server has until its answer begins.
  pub one_try: Option<Duration>,
  /// The only server that can answer, because it has the call that the request is about.
  pub only: Option<Place>,
  /// Whether the request opens a WebSocket or a `WebTransport` session.
  pub websocket: bool,
  /// The step in a trace that asks the backend. Without traces there is none.
  pub trace: Option<TraceContext>,
}

pub type FromBackend = Response<Either<limentin_upstream::Answer<Body>, Body>>;
pub type Answer = (FromBackend, Taken);

enum Trouble {
  Send(NoReply),
  Silent,
  /// It answered with a switch to another protocol, which we never asked for.
  Switched,
}

impl<'a> Exchange<'a> {
  /// `None` when there is no such pool.
  pub fn new(
    snapshot: &'a Snapshot,
    pool: &Name,
    parts: &'a Parts,
    path: &'a PathAndQuery,
    body: Body,
    way: Way,
  ) -> Option<Self> {
    let (body, progress) = track(body);
    Some(Self {
      backend: snapshot.backend(pool)?,
      pool: snapshot.pools.get(pool)?,
      parts,
      path,
      body: Untouched::new(body),
      progress,
      way,
      spans: &snapshot.observer.spans,
      pool_name: pool.clone(),
      choice: Choice::default(),
    })
  }

  /// Without a server, it ends with `nobody`.
  pub async fn run(&self, nobody: Failure) -> Result<Answer, Failure> {
    let retry = self.pool.retry();
    let start = Instant::now();
    let mut tried = self.choice.avoid.to_vec();
    let mut tries = 0;
    // What the client gets if no other server can do better.
    let mut last: Result<Answer, Failure> = Err(nobody);
    loop {
      let mut taken = self.take(&tried).await;
      if taken.is_none() && retry.again && !tried.is_empty() {
        tried.clear();
        taken = self.take(&tried).await;
      }
      let Some(taken) = taken else {
        return last;
      };
      tried.push(taken.server().address);
      tries += 1;
      let more = tries < retry.attempts && start.elapsed() < retry.within;
      let result = match self.way.one_try {
        None => self.try_once(&taken).await,
        Some(limit) => match timeout(limit, self.try_once(&taken)).await {
          Ok(result) => result,
          Err(_) => Err(Trouble::Silent),
        },
      };
      let untouched = self.body.is_untouched();
      // A request that may have had an effect is never sent twice.
      let repeatable =
        untouched && (self.choice.is_repeatable || self.parts.method.is_idempotent());
      match result {
        Ok(response) => {
          taken.answered(response.status());
          let again = more
            && repeatable
            && retry.statuses.contains(&response.status())
            && self.pool.may_try_again();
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
          if !(more && again && self.pool.may_try_again()) {
            return Err(failure);
          }
          last = Err(failure);
        }
      }
      if !retry.pause.is_zero() {
        Box::pin(sleep(pause(retry.pause, tries))).await;
      }
    }
  }

  async fn take(&self, tried: &[Place]) -> Option<Taken> {
    let ask = Ask {
      client: self.way.client.ip(),
      path: self.path.path(),
      headers: &self.parts.headers,
      tried,
      only: self.way.only,
      key: None,
      hash: noted_hash_key(&self.parts.extensions),
      scores: self.choice.scores,
    };
    self.pool.take(&ask).await.ok()
  }

  fn explain(
    &self,
    trouble: &Trouble,
    taken: &Taken,
    repeatable: bool,
    untouched: bool,
  ) -> (Failure, bool) {
    let bad = |text: &str| Failure::new(StatusCode::BAD_GATEWAY, text);
    let (what, mut failure, again) = match trouble {
      Trouble::Send(NoReply::Script(limentin_fastcgi::CallError::Impossible(why))) => (
        (*why).to_owned(),
        Failure::new(StatusCode::NOT_FOUND, "nothing is served here"),
        false,
      ),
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
        Failure::new(StatusCode::GATEWAY_TIMEOUT, "the backend did not answer"),
        repeatable
          && self
            .pool
            .retry()
            .statuses
            .contains(&StatusCode::GATEWAY_TIMEOUT),
      ),
    };
    failure.cause = Some(taken.went_wrong(&what));
    (failure, again)
  }

  async fn try_once(&self, taken: &Taken) -> Result<FromBackend, Trouble> {
    let Some(body) = self.body.body() else {
      return Err(Trouble::Silent);
    };
    let mut parts = self.parts.clone();
    let step = self.way.trace.map(TraceContext::child);
    if let Some(header) = step.and_then(TraceContext::header) {
      parts.headers.insert("traceparent", header);
    }
    let start = Instant::now();
    let result = self
      .send_once(Request::from_parts(parts, body), taken)
      .await;
    if let Some((context, parent)) = step.zip(self.way.trace).filter(|(step, _)| step.sampled) {
      let status = result.as_ref().map(Response::status).ok();
      let mut facts = vec![
        ("http.request.method", self.parts.method.to_string().into()),
        ("server.address", taken.label().to_owned().into()),
      ];
      if let Some(status) = status {
        facts.push(("http.response.status_code", status.as_u16().into()));
      }
      self.spans.add(Span {
        context,
        parent: parent.span,
        kind: Kind::Client,
        name: format!("{} {}", self.parts.method, self.pool_name),
        start: before_now(start.elapsed()),
        end: SystemTime::now(),
        is_error: status.is_none_or(|status| status.is_server_error()),
        facts,
      });
    }
    result
  }

  async fn send_once(
    &self,
    mut request: Request<Body>,
    taken: &Taken,
  ) -> Result<FromBackend, Trouble> {
    let server = taken.server();
    // Without the host of a client, the server is asked by its own name.
    if request.uri().authority().is_none()
      && !request.headers().contains_key(header::HOST)
      && let Ok(host) = HeaderValue::from_str(&own_host(server))
    {
      request.headers_mut().insert(header::HOST, host);
    }
    if let Some(scripts) = &self.backend.scripts {
      let mut send = Box::pin(self.send_to_script(scripts, request, server));
      return self.in_time(send.as_mut(), self.way.idle).await;
    }
    if let Some(quic) = &self.backend.quic
      && !self.way.websocket
    {
      let mut request = Some(request);
      let answer = {
        let mut send = Box::pin(self.send_http3(quic, &mut request, server));
        self.in_time(send.as_mut(), self.way.idle).await?
      };
      if let Some(answer) = answer {
        return Ok(answer);
      }
      let Some(request) = request else {
        return Err(Trouble::Silent);
      };
      return self.send_over_tcp(request, server).await;
    }
    self.send_over_tcp(request, server).await
  }

  async fn send_to_script(
    &self,
    scripts: &Scripts,
    mut request: Request<Body>,
    server: Server<'_>,
  ) -> Result<FromBackend, NoReply> {
    for _ in 0..MOST_CONNECTIONS {
      let (parts, body) = request.into_parts();
      let again = parts.clone();
      let request_now = Request::from_parts(parts, body);
      let answer = scripts.send(request_now, self.path, server.address, &self.way);
      let error = match answer.await {
        Ok(answer) => return Ok(answer.map(Either::Right)),
        Err(error) => error,
      };
      let body = self.body.body().filter(|_| self.body.is_untouched());
      match body.filter(|_| matches!(error, limentin_fastcgi::CallError::Stale)) {
        Some(body) => request = Request::from_parts(again, body),
        None => return Err(NoReply::Script(error)),
      }
    }
    let text = "all connections were closed".to_owned();
    Err(NoReply::Unreachable(text))
  }

  /// `None`: it has to go over TCP. Then the request is still there.
  async fn send_http3(
    &self,
    quic: &Quic,
    request: &mut Option<Request<Body>>,
    server: Server<'_>,
  ) -> Result<Option<FromBackend>, NoReply> {
    for _ in 0..MOST_CONNECTIONS {
      let Some(address) = server.address.ip() else {
        return Ok(None);
      };
      let lease = match quic.peers.take(address, server.host).await {
        Ok(lease) => lease,
        Err(reason) if quic.is_only_way => return Err(NoReply::Unreachable(reason)),
        Err(_) => return Ok(None),
      };
      let is_new = lease.is_new();
      let Some(mut now) = request.take() else {
        break;
      };
      shape_http2(&mut now, self.path, true).map_err(NoReply::Tcp)?;
      let (parts, body) = now.into_parts();
      let again = parts.clone();
      let error = match lease.send(Request::from_parts(parts, body)).await {
        Ok(answer) => return Ok(Some(answer.map(Either::Right))),
        Err(error) => error,
      };
      // An old connection can turn out to be dead only when it is used.
      let is_lost = matches!(error, CallError::Connection(_));
      let is_safe = matches!(error, CallError::Unsent(_))
        || is_lost && !is_new && self.parts.method.is_idempotent();
      let body = self.body.body().filter(|_| self.body.is_untouched());
      let Some(body) = body.filter(|_| is_safe) else {
        return Err(NoReply::Quic(error));
      };
      *request = Some(Request::from_parts(again, body));
    }
    if quic.is_only_way {
      let text = "no connection takes the request".to_owned();
      return Err(NoReply::Unreachable(text));
    }
    Ok(None)
  }

  async fn send_over_tcp(
    &self,
    request: Request<Body>,
    server: Server<'_>,
  ) -> Result<FromBackend, Trouble> {
    let send = async {
      let first = self
        .pool
        .send_proxy_protocol()
        .map(|version| limentin_client::write_header(version, self.way.client, self.way.local));
      let purpose = if self.way.websocket {
        Purpose::Upgrade
      } else {
        Purpose::Requests
      };
      if first.is_none() && !self.way.websocket {
        let answer = self.backend.tcp.send(request, self.path, server).await;
        return answer.map_err(NoReply::Tcp);
      }
      let first = first.unwrap_or_default();
      let alone = self
        .backend
        .tcp
        .send_alone(&first, request, self.path, server, purpose);
      Box::pin(alone).await.map_err(NoReply::Tcp)
    };
    let response = self.in_time(pin!(send), self.way.idle).await?;
    let response = response.map(Either::Left);
    if response.status() == StatusCode::SWITCHING_PROTOCOLS && !self.way.websocket {
      return Err(Trouble::Switched);
    }
    Ok(response)
  }

  /// A long upload may take its time, as long as it moves.
  async fn in_time<T>(
    &self,
    mut send: Pin<&mut impl Future<Output = Result<T, NoReply>>>,
    idle: Duration,
  ) -> Result<T, Trouble> {
    loop {
      match timeout(idle, &mut send).await {
        Ok(answer) => return answer.map_err(Trouble::Send),
        Err(_) if self.progress.since_last_look() => {}
        Err(_) => return Err(Trouble::Silent),
      }
    }
  }
}

fn own_host(server: Server<'_>) -> String {
  match server.address {
    Place::Ip(address) if !matches!(address.port(), 80 | 443) => {
      format!("{}:{}", server.host, address.port())
    }
    _ => server.host.to_owned(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn pauses_get_longer_up_to_a_limit() {
    let first = Duration::from_millis(100);
    for (tries, longest) in [(1, 100), (2, 200), (4, 800), (20, 10_000), (99, 10_000)] {
      let pause = pause(first, tries).as_millis();
      assert!(
        (longest * 3 / 4..=longest).contains(&pause),
        "{tries}: {pause}"
      );
    }
  }
}
