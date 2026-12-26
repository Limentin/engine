use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::time::{Duration, Instant, SystemTime};

use http::request::Parts;
use http::uri::PathAndQuery;
use http::{Request, Response, StatusCode};
use limentin_base::{Name, log};
use limentin_http::{Body, Progress, Untouched, track};
use limentin_observe::{Kind, Span, TraceContext};
use limentin_upstream::{Ask, Backends, Pool, Purpose, SendError, Taken};
use tokio::time::timeout;

use crate::record::{Spans, before_now};
use crate::reply::Failure;
use crate::snapshot::Snapshot;

/// One request on its way to the servers of a pool, until one of them answers.
pub struct Exchange<'a> {
  backends: &'a Backends<Body>,
  pool: &'a Pool,
  parts: &'a Parts,
  path: &'a PathAndQuery,
  body: Untouched,
  progress: Progress,
  way: Way,
  spans: &'a Spans,
  pool_name: Name,
}

/// Between whom a request travels, and how.
#[derive(Clone, Copy)]
pub struct Way {
  pub client: SocketAddr,
  /// What the client connected to.
  pub local: SocketAddr,
  /// How long a server may stay silent.
  pub idle: Duration,
  pub websocket: bool,
  /// The step in a trace that asks the backend. Without traces there is none.
  pub trace: Option<TraceContext>,
}

pub type FromBackend = Response<limentin_upstream::Answer<Body>>;
pub type Answer = (FromBackend, Taken);

enum Trouble {
  Send(SendError),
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
      backends: snapshot.backends(pool)?,
      pool: snapshot.pools.get(pool)?,
      parts,
      path,
      body: Untouched::new(body),
      progress,
      way,
      spans: &snapshot.observer.spans,
      pool_name: pool.clone(),
    })
  }

  /// Without a server, it ends with `nobody`.
  pub async fn run(&self, nobody: Failure) -> Result<Answer, Failure> {
    let retry = self.pool.retry();
    let start = Instant::now();
    let mut tried: Vec<SocketAddr> = Vec::new();
    // What the client gets if no other server can do better.
    let mut last: Result<Answer, Failure> = Err(nobody);
    loop {
      let ask = Ask {
        client: self.way.client.ip(),
        path: self.path.path(),
        headers: &self.parts.headers,
        tried: &tried,
      };
      let Ok(taken) = self.pool.take(&ask).await else {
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
    }
  }

  fn explain(
    &self,
    trouble: &Trouble,
    taken: &Taken,
    repeatable: bool,
    untouched: bool,
  ) -> (Failure, bool) {
    let bad = |text: &str| Failure::new(StatusCode::BAD_GATEWAY, text);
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
        Failure::new(StatusCode::GATEWAY_TIMEOUT, "the backend did not answer"),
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

  async fn send_once(&self, request: Request<Body>, taken: &Taken) -> Result<FromBackend, Trouble> {
    let server = taken.server();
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
        return self.backends.send(request, self.path, server).await;
      }
      let first = first.unwrap_or_default();
      let alone = self
        .backends
        .send_alone(&first, request, self.path, server, purpose);
      Box::pin(alone).await
    };
    let response = self.in_time(pin!(send), self.way.idle).await?;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS && !self.way.websocket {
      return Err(Trouble::Switched);
    }
    Ok(response)
  }

  /// A long upload may take its time, as long as it moves.
  async fn in_time(
    &self,
    mut send: Pin<&mut impl Future<Output = Result<FromBackend, SendError>>>,
    idle: Duration,
  ) -> Result<FromBackend, Trouble> {
    loop {
      match timeout(idle, &mut send).await {
        Ok(answer) => return answer.map_err(Trouble::Send),
        Err(_) if self.progress.since_last_look() => {}
        Err(_) => return Err(Trouble::Silent),
      }
    }
  }
}
