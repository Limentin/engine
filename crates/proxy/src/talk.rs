//! One TCP connection or UDP session of a stream: what rules and logs can know about it, and what
//! the rules make of it.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use limentin_base::{Name, QuietLog};
use limentin_config::{Action, AnswerBody, Field, Protocol, Stream, Template};
use limentin_expression::{Facts, Found};
use limentin_limits::{Pass, Refused, Speed};
use limentin_stream::Hello;
use limentin_upstream::{Ask, NoServer, Pool, Taken};

use crate::facts::{look_up, milliseconds};
use crate::forward::TlsFacts;
use crate::gateway::Gateway;
use crate::record::talk_is_over;
use crate::snapshot::Snapshot;
use limentin_limits::caps::{Full, Inside};

static DRY_RUNS: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// The two ends of a client.
#[derive(Clone, Debug)]
pub struct Between {
  /// The address in the config, which finds the stream.
  pub listen: SocketAddr,
  /// What the client sent to.
  pub local: SocketAddr,
  pub client: SocketAddr,
  pub private_link: Option<String>,
}

/// When it goes, the connection is over, and the logs hear about it.
pub struct Talk {
  /// `None` for a connection that somebody only thinks of. The logs need the config of the end, and
  /// a connection may live longer than many configs.
  pub gateway: Option<Arc<Gateway>>,
  pub stream: Name,
  pub protocol: Protocol,
  pub between: Between,
  /// When the gateway ends TLS.
  pub tls: Option<TlsFacts>,
  /// What the client said before the handshake.
  pub hello: Option<Hello>,
  pub started: Instant,
  /// In the numbers of HTTP, so that logs and metrics can tell success from failure.
  pub status: StatusCode,
  pub server: Option<String>,
  pub server_time: Option<Duration>,
  pub received: u64,
  pub sent: u64,
  pub finished: bool,
  request_id: OnceLock<String>,
  random: OnceLock<u32>,
}

impl Drop for Talk {
  fn drop(&mut self) {
    if let Some(gateway) = &self.gateway {
      talk_is_over(&gateway.snapshot(), self);
    }
  }
}

/// A connection as one config sees it.
#[derive(Clone, Copy)]
pub struct Seen<'a> {
  pub talk: &'a Talk,
  pub snapshot: &'a Snapshot,
}

impl Facts for Seen<'_> {
  fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
    let talk = self.talk;
    let yes = |is: bool| Cow::Borrowed(if is { "yes" } else { "no" });
    let tls = talk.tls.as_ref();
    let identity = tls.and_then(|tls| tls.identity.as_ref());
    let hello = talk.hello.as_ref();
    Some(match field {
      Field::VirtualServer => Cow::Borrowed(talk.stream.as_str()),
      Field::Protocol => Cow::Borrowed(talk.protocol.name()),
      Field::Client => Cow::Owned(talk.between.client.ip().to_canonical().to_string()),
      Field::Port => Cow::Owned(talk.between.local.port().to_string()),
      Field::RequestId => Cow::Borrowed(talk.id()),
      Field::PrivateLink => Cow::Borrowed(talk.between.private_link.as_deref()?),
      Field::TlsVersion => Cow::Borrowed(tls?.version),
      Field::TlsHost => {
        let ended = tls.and_then(|tls| tls.host.as_deref());
        Cow::Borrowed(ended.or_else(|| hello?.host.as_deref())?)
      }
      Field::TlsAlpn => match (tls, hello) {
        (Some(tls), _) => Cow::Borrowed(tls.alpn.as_deref()?),
        (None, hello) => Cow::Owned(hello.filter(|hello| !hello.alpn.is_empty())?.alpn.join(",")),
      },
      Field::TlsPostQuantum => yes(tls?.post_quantum),
      Field::TlsClientSubject => Cow::Borrowed(identity?.subject.as_str()),
      Field::TlsClientSerial => Cow::Borrowed(identity?.serial.as_str()),
      Field::Random => Cow::Owned(talk.random.get_or_init(|| fastrand::u32(..)).to_string()),
      Field::Time(_) | Field::Table(_) | Field::Split(_) | Field::Counter(_) => {
        look_up(self.snapshot, field, self)?
      }
      Field::Status => Cow::Owned(talk.status.as_u16().to_string()),
      Field::Server => Cow::Borrowed(talk.server.as_deref()?),
      Field::ServerTime => Cow::Owned(milliseconds(talk.server_time?)),
      Field::Duration => Cow::Owned(milliseconds(talk.started.elapsed())),
      Field::BytesSent => Cow::Owned(talk.sent.to_string()),
      Field::BytesReceived => Cow::Owned(talk.received.to_string()),
      Field::Finished => yes(talk.finished),
      // The config keeps them out of rules for streams, but one log can be for both.
      _ => return None,
    })
  }
}

impl Seen<'_> {
  fn key(&self, by: &Template) -> String {
    by.fill(self, &Found::default()).into_owned()
  }
}

/// What the rules want.
pub enum Verdict {
  Pool(Name),
  Answer(Bytes),
  Refuse,
}

/// What a connection has to keep while it lasts.
#[derive(Default)]
pub struct Passes {
  _passes: Vec<Pass>,
  speeds: Vec<Speed>,
  pub plugins: Vec<Name>,
}

impl Passes {
  /// How long to wait after the client got this many bytes.
  pub fn pace(&self, bytes: usize) -> Duration {
    let now = Instant::now();
    let waits = self.speeds.iter().map(|speed| speed.sent(bytes, now));
    waits.max().unwrap_or_default()
  }
}

impl Talk {
  pub fn new(gateway: Option<Arc<Gateway>>, stream: &Stream, between: Between) -> Self {
    Self {
      gateway,
      stream: stream.name.clone(),
      protocol: stream.protocol,
      between,
      tls: None,
      hello: None,
      started: Instant::now(),
      // Until something else is known, the client is the one who left.
      status: StatusCode::BAD_REQUEST,
      server: None,
      server_time: None,
      received: 0,
      sent: 0,
      finished: false,
      request_id: OnceLock::new(),
      random: OnceLock::new(),
    }
  }

  pub fn id(&self) -> &str {
    let new = || format!("{:032x}", fastrand::u128(..));
    self.request_id.get_or_init(new)
  }

  /// Takes one of the places that the stream has. `None` when there is none, with the reason in
  /// the status.
  pub fn enter(&mut self, snapshot: &Snapshot, stream: &Stream) -> Option<Inside> {
    let counters = snapshot.counters(&stream.name)?;
    let (most, rate) = (stream.connections, stream.connections_per_second);
    match counters.enter(most, rate, Instant::now()) {
      Ok(inside) => Some(inside),
      Err(full) => {
        self.status = match full {
          Full::TooMany => StatusCode::SERVICE_UNAVAILABLE,
          Full::TooFast => StatusCode::TOO_MANY_REQUESTS,
        };
        None
      }
    }
  }

  /// Runs the rules. The config made sure that nothing in them needs a request.
  pub fn decide(&mut self, snapshot: &Snapshot, stream: &Stream) -> (Verdict, Passes) {
    let mut passes = Passes::default();
    let mut pool = stream.pool.as_ref();
    for rule in &stream.rules {
      let mut found = Found::default();
      let seen = Seen {
        talk: self,
        snapshot,
      };
      if let Some(when) = &rule.when
        && !when.holds(&seen, &mut found)
      {
        continue;
      }
      for action in &rule.actions {
        let seen = Seen {
          talk: self,
          snapshot,
        };
        match action {
          Action::Limit(name) => {
            if let Err(status) = limit(seen, name, &mut passes) {
              self.status = status;
              return (Verdict::Refuse, passes);
            }
          }
          Action::Count(name) => seen.count(name),
          Action::Pool(chosen) => pool = Some(chosen),
          Action::Plugin(name) => passes.plugins.push(name.clone()),
          Action::Answer(answer) => {
            let answer = match &answer.body {
              AnswerBody::Text(text) => text.fill(&seen, &found).into_owned().into(),
              AnswerBody::File(file) => snapshot.answer_file(file).unwrap_or_default(),
            };
            self.status = StatusCode::OK;
            return (Verdict::Answer(answer), passes);
          }
          Action::Refuse => {
            self.status = StatusCode::FORBIDDEN;
            return (Verdict::Refuse, passes);
          }
          _ => {}
        }
      }
      if rule.last {
        break;
      }
    }
    match pool {
      Some(pool) => (Verdict::Pool(pool.clone()), passes),
      None => {
        self.status = StatusCode::NOT_FOUND;
        (Verdict::Refuse, passes)
      }
    }
  }

  /// The next server for this client. Without one, the status says why.
  pub async fn take(&mut self, pool: &Pool, tried: &[SocketAddr]) -> Option<Taken> {
    let ask = Ask {
      client: self.between.client.ip(),
      path: "",
      headers: &HeaderMap::new(),
      tried,
      only: None,
    };
    match pool.take(&ask).await {
      Ok(taken) => {
        self.server = Some(taken.label().to_owned());
        Some(taken)
      }
      Err(why) => {
        // If one was tried, its failure says more.
        if tried.is_empty() {
          self.status = StatusCode::SERVICE_UNAVAILABLE;
          let why = match why {
            NoServer::Down => "no server is up",
            NoServer::Busy => "all servers are busy",
            NoServer::Failing => "too many of its connections fail",
          };
          NOBODY.log(&format!("stream {}: {why}", self.stream));
        }
        None
      }
    }
  }

  pub fn server_failed(&mut self, taken: &Taken, status: StatusCode, why: &str) {
    taken.failed();
    self.status = status;
    TROUBLE.log(&format!("{}: {why}", taken.label()));
  }
}

static NOBODY: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);
/// Everybody can open UDP sessions, so what goes wrong with them may not fill the log.
static TROUBLE: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// Whether another server may get what this one didn't take.
pub fn may_try_again(pool: &Pool, tried: &[SocketAddr], since: Instant) -> bool {
  let retry = pool.retry();
  u32::try_from(tried.len()).is_ok_and(|count| count < retry.attempts)
    && since.elapsed() < retry.within
    && pool.may_try_again()
}

impl Seen<'_> {
  fn count(&self, name: &Name) {
    let mut counters = self.snapshot.config.counters.iter();
    if let Some(counter) = counters.find(|counter| counter.name == *name) {
      let key = self.key(&counter.by);
      self.snapshot.counts.count(name, &key, Instant::now());
    }
  }
}

fn limit(seen: Seen<'_>, name: &Name, passes: &mut Passes) -> Result<(), StatusCode> {
  let limiters = &seen.snapshot.limiters;
  let Some(by) = limiters.key(name) else {
    return Ok(());
  };
  let key = seen.key(by);
  let Some((result, pass)) = limiters.enter(name, &key, Instant::now()) else {
    return Ok(());
  };
  match result {
    Err(Refused {
      status,
      dry_run: false,
      ..
    }) => return Err(status),
    Err(_) => DRY_RUNS.log(&format!("limiter {name} would refuse {key:?}")),
    Ok(()) => {}
  }
  passes.speeds.extend(pass.speed());
  passes._passes.push(pass);
  Ok(())
}
