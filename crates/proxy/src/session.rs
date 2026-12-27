//! `WebTransport` sessions: from the request that asks for one to the line in the log at its end.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use http::request::Parts;
use http::uri::PathAndQuery;
use http::{Request, StatusCode, header};
use limentin_base::{Level, Name};
use limentin_config::WebTransport;
use limentin_http::{hold, limit_idle};
use limentin_quic::{
  Meter, Offer, Opened, Session, SessionEnd, SessionLimits, SessionNumbers, carry,
};
use limentin_status::SessionTotals;
use limentin_upstream::{Ask, Taken, noted_hash_key, shape_http2};
use tokio::sync::oneshot;
use tokio::time::timeout;

use crate::backend::Quic;
use crate::exchange::Way;
use crate::reply::{Failure, From, Reply};
use crate::visit::Visit;

/// One that is open.
struct Active(Arc<SessionTotals>);

impl Active {
  fn new(totals: Arc<SessionTotals>) -> Self {
    totals.active.fetch_add(1, Ordering::Relaxed);
    totals.sessions.fetch_add(1, Ordering::Relaxed);
    Self(totals)
  }
}

impl Drop for Active {
  fn drop(&mut self) {
    self.0.active.fetch_sub(1, Ordering::Relaxed);
  }
}

/// What a session was, for the logs.
pub struct Over {
  pub numbers: Arc<SessionNumbers>,
  pub end: SessionEnd,
}

impl Over {
  pub fn reason(&self) -> &'static str {
    match self.end {
      SessionEnd::Client => "client",
      SessionEnd::Server => "server",
      SessionEnd::ClientLost => "client-lost",
      SessionEnd::ServerLost => "server-lost",
      SessionEnd::Idle => "idle",
      SessionEnd::Lifetime => "lifetime",
      SessionEnd::Left => "left",
    }
  }
}

/// Finds a server that takes the session, and joins both ends.
pub async fn open_session(
  visit: &mut Visit<'_>,
  pool: &Name,
  path: &PathAndQuery,
  offer: &Offer,
  options: &WebTransport,
  nobody: Failure,
) -> Result<Reply, Failure> {
  let bad = |text: &str| Failure::new(StatusCode::BAD_GATEWAY, text);
  let snapshot = visit.snapshot;
  let gone = || bad("the pool of the session is gone");
  let quic = snapshot.backend(pool).ok_or_else(gone)?.quic.as_ref();
  let quic = quic.ok_or_else(|| bad("the servers of this route have no HTTP/3"))?;
  let pool = snapshot.pools.get(pool).ok_or_else(gone)?;
  let retry = pool.retry();
  let start = Instant::now();
  let mut tried = Vec::new();
  let mut last = nobody;
  loop {
    let ask = Ask {
      client: visit.way.client.ip(),
      path: path.path(),
      headers: &visit.parts.headers,
      tried: &tried,
      only: None,
      key: None,
      hash: noted_hash_key(&visit.parts.extensions),
      scores: None,
    };
    let Ok(taken) = pool.take(&ask).await else {
      return Err(last);
    };
    tried.push(taken.server().address);
    match ask_for_session(&visit.parts, visit.way, quic, path, &taken).await {
      Ok(opened) => {
        let (status, headers) = match &opened {
          Opened::Session(head, _) | Opened::Refused(head) => (head.status(), head.headers()),
        };
        taken.answered(status);
        pool.learn(&taken, headers);
        return join_ends(visit, offer, options, opened, taken);
      }
      Err(reason) => {
        taken.failed();
        Level::Error.log(&format!(
          "{}: no WebTransport session: {reason}",
          taken.label()
        ));
        last = bad("the backend could not answer");
        // Without an answer the server may have opened it. Then it soon hears that nobody is there.
        let more = u32::try_from(tried.len()).is_ok_and(|count| count < retry.attempts)
          && start.elapsed() < retry.within;
        if !(more && pool.may_try_again()) {
          return Err(last);
        }
      }
    }
  }
}

async fn ask_for_session(
  parts: &Parts,
  way: Way,
  quic: &Quic,
  path: &PathAndQuery,
  taken: &Taken,
) -> Result<Opened, String> {
  let mut request = Request::from_parts(parts.clone(), ());
  shape_http2(&mut request, path, true).map_err(|error| error.to_string())?;
  if let Some(header) = way.trace.and_then(|trace| trace.header()) {
    request.headers_mut().insert("traceparent", header);
  }
  let server = taken.server();
  // Its own connection: old clients and servers can't tell the sessions of one apart.
  let address = server.address.ip().ok_or("it has no address")?;
  let peer = quic.peers.connect_for_session(address, server.host);
  let peer = peer.await?;
  let opened = timeout(way.idle, peer.open_session(request)).await;
  let opened = opened.map_err(|_| "no answer in time".to_owned())?;
  opened.map_err(|error| error.to_string())
}

fn join_ends(
  visit: &mut Visit<'_>,
  offer: &Offer,
  options: &WebTransport,
  opened: Opened,
  taken: Taken,
) -> Result<Reply, Failure> {
  let from = From::of(&taken);
  let set_cookie = taken.set_cookie.clone();
  let mut reply = match opened {
    Opened::Refused(answer) => {
      let idle = visit.way.idle;
      let answer = answer.map(|body| hold(limit_idle(body, idle), taken));
      Reply::from_backend(answer, from)
    }
    Opened::Session(answer, server) => {
      let Some((client, messages)) = offer.take() else {
        let text = "the client has its session already";
        return Err(Failure::new(StatusCode::INTERNAL_SERVER_ERROR, text));
      };
      let reply = Reply::from_backend(answer.map(|_| messages), from);
      let lives = start(visit, options, client, server, taken);
      Reply {
        switched: true,
        lives: Some(lives),
        ..reply
      }
    }
  };
  if let Some(cookie) = set_cookie {
    let headers = reply.response.headers_mut();
    headers.append(header::SET_COOKIE, cookie);
  }
  Ok(reply)
}

fn start(
  visit: &mut Visit<'_>,
  options: &WebTransport,
  client: Session,
  server: Session,
  taken: Taken,
) -> oneshot::Receiver<Over> {
  let totals = Arc::clone(&visit.snapshot.observer.sessions);
  let ends = &visit.known.ends;
  let leave = ends.have_to_leave();
  let held = (
    Arc::clone(&ends.held),
    taken,
    std::mem::take(&mut visit.guards),
  );
  let limits = SessionLimits {
    streams: options.streams,
    datagrams_per_second: options.datagrams_per_second,
    idle: options.idle,
    lifetime: options.lifetime,
    leave: grace(visit.snapshot.config.limits.shutdown_timeout),
  };
  let numbers = Arc::new(SessionNumbers::default());
  let meter = Meter([Arc::clone(&numbers), Arc::clone(&totals.numbers)]);
  let (over, lives) = oneshot::channel();
  tokio::spawn(async move {
    let active = Active::new(totals);
    let end = Box::pin(carry(client, server, limits, leave, meter)).await;
    let _ = over.send(Over { numbers, end });
    drop((active, held));
  });
  lives
}

/// Both ends can finish what they do. The rest is for saying goodbye, which has to be over before
/// the gateway stops.
fn grace(shutdown: Duration) -> Duration {
  shutdown / 3
}
