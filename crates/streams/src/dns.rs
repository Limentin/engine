//! DNS questions, from the bytes of a client to the bytes for it. `limentin_dns` knows what they
//! mean, and this module brings them there and to other servers. Each question is a [`Talk`] of its
//! own, so rules, limits and logs are about questions, not about connections.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Buf, Bytes, BytesMut};
use http::StatusCode;
use limentin_base::Name;
use limentin_client::TlsFacts;
use limentin_config::{Config, Protocol, Site, Stream};
use limentin_dns::{
  Asked, Asking, Code, Finish, From, Kept, Key, Look, Now, Outcome, Own, Server, Servers,
  SiteState, SiteStatus, Sites, Unread, Waiting,
};
use limentin_expression::Found;
use limentin_upstream::{Dial, Pool, Pools, Purpose, Stream as Wire, To};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::{sleep_until, timeout};

use crate::talk::{Between, DnsFacts, Talk, Verdict, may_try_again};
use crate::{House, Rooms, Seen};

/// Questions of one client that wait at the same time.
pub(crate) const MOST_WAITING: usize = 64;
/// How long a client waits when we have an old answer for it (RFC 8767).
const PATIENCE: Duration = Duration::from_millis(1800);
/// And when there is none. Clients give up at about the same time.
const LONGEST: Duration = Duration::from_secs(10);
/// Open connections to servers that nobody uses at the moment, and how long they are kept.
const MOST_IDLE: usize = 64;
const IDLE: Duration = Duration::from_secs(5);
/// Of an answer over UDP. We ask for 1232 bytes, and some servers don't listen.
const LARGEST: usize = 4096;

/// What one config needs for DNS.
pub struct Dns {
  pub servers: Servers,
  /// They stay when the config changes, like the connections.
  pub sites: Arc<Sites>,
  lines: Arc<Lines>,
}

impl Dns {
  /// # Errors
  /// When a zone can't be used.
  pub fn load(config: &Config, before: Option<&Self>) -> Result<Self, String> {
    Ok(Self {
      servers: Servers::load(config, before.map(|before| &before.servers))?,
      sites: before.map_or_else(Arc::default, |before| Arc::clone(&before.sites)),
      lines: before.map_or_else(Arc::default, |before| Arc::clone(&before.lines)),
    })
  }

  /// Whether a site is up, as far as this gateway knows.
  #[must_use]
  pub fn state(&self, site: &Site, config: &Config, pools: &Pools) -> SiteState {
    let me = config.cluster.as_ref().map(|cluster| &cluster.name);
    let works = |names: &[Name]| take_clients(pools, names);
    self.sites.state(site, me, works, Instant::now())
  }

  /// What the other gateways don't know yet about the sites, or everything.
  #[must_use]
  pub fn news(
    &self,
    config: &Config,
    pools: &Pools,
    me: &Name,
    everything: bool,
  ) -> Option<Vec<(String, bool)>> {
    let works = |names: &[Name]| take_clients(pools, names);
    self.sites.news(&config.sites, me, works, everything)
  }

  /// For people who look at the gateway.
  #[must_use]
  pub fn status(&self, config: &Config, pools: &Pools) -> Vec<SiteStatus> {
    let sites = config.sites.iter();
    let status = |site| limentin_dns::status_of_site(site, self.state(site, config, pools));
    sites.map(status).collect()
  }
}

fn take_clients(pools: &Pools, names: &[Name]) -> bool {
  let mut names = names.iter();
  names.all(|name| pools.get(name).is_some_and(|pool| pool.takes_clients()))
}

/// Connections to DNS servers over TCP or TLS that wait for the next question.
#[derive(Default)]
struct Lines(Mutex<Vec<Line>>);

struct Line {
  pool: Name,
  address: SocketAddr,
  since: Instant,
  wire: Wire,
}

impl Lines {
  fn take(&self, pool: &Name, address: SocketAddr) -> Option<Wire> {
    let mut lines = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    lines.retain(|line| line.since.elapsed() < IDLE);
    let fits = |line: &Line| line.address == address && line.pool == *pool;
    let place = lines.iter().rposition(fits)?;
    Some(lines.swap_remove(place).wire)
  }

  fn keep(&self, pool: &Name, address: SocketAddr, wire: Wire) {
    let mut lines = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    if lines.len() < MOST_IDLE {
      lines.push(Line {
        pool: pool.clone(),
        address,
        since: Instant::now(),
        wire,
      });
    }
  }
}

/// An entry of `[[dns]]` in one config.
#[derive(Clone)]
pub(crate) struct Here {
  pub rooms: Arc<dyn Rooms>,
  /// Its place among the streams of the config.
  number: usize,
  server: Arc<Server>,
}

impl Here {
  pub fn find(rooms: &Arc<dyn Rooms>, name: &Name, protocol: Protocol) -> Option<Self> {
    let mut streams = rooms.config().streams.iter();
    let number = streams.position(|stream| stream.name == *name && stream.protocol == protocol)?;
    Some(Self {
      server: Arc::clone(rooms.dns().servers.get(name)?),
      rooms: Arc::clone(rooms),
      number,
    })
  }

  /// The same in the config that is used now. A connection may live longer than its config.
  fn renew(&mut self, house: &dyn House) -> Option<()> {
    let rooms = house.rooms();
    if !Arc::ptr_eq(&rooms, &self.rooms) {
      let stream = self.stream()?;
      *self = Self::find(&rooms, &stream.name, stream.protocol)?;
    }
    Some(())
  }

  pub fn stream(&self) -> Option<&Stream> {
    self.rooms.config().streams.get(self.number)
  }
}

/// Whoever asks, and how.
#[derive(Clone)]
pub(crate) struct Client {
  pub between: Between,
  pub tls: Option<TlsFacts>,
  /// Whether its address may be a lie, and long answers don't get through.
  pub is_datagram: bool,
}

type Answer = Option<Vec<u8>>;

pub(crate) enum Step {
  /// `None` when silence is better.
  Done(Answer),
  Wait(Pin<Box<dyn Future<Output = Answer> + Send>>),
}

/// A question under way. When it goes, the logs hear about it.
struct Question {
  here: Here,
  talk: Talk,
  asked: Asked,
  finish: Finish,
}

impl Question {
  fn done(mut self, bytes: Vec<u8>, code: Code, from: From) -> Answer {
    let bytes = limentin_dns::finish(bytes, &self.asked, self.finish);
    self.note(code, from, bytes.len());
    Some(bytes)
  }

  fn only(mut self, code: Code) -> Answer {
    let bytes = limentin_dns::only(code, &self.asked, self.finish);
    self.note(code, From::Nobody, bytes.len());
    Some(bytes)
  }

  fn note(&mut self, code: Code, from: From, length: usize) {
    self.here.server.counts.add(from, code);
    let talk = &mut self.talk;
    talk.sent = u64::try_from(length).unwrap_or(0);
    talk.finished = true;
    let is_limited = talk.status == StatusCode::TOO_MANY_REQUESTS;
    if !is_limited {
      talk.status = match code {
        Code::NOERROR | Code::NXDOMAIN => StatusCode::OK,
        Code::REFUSED => StatusCode::FORBIDDEN,
        Code::SERVFAIL => StatusCode::BAD_GATEWAY,
        _ => StatusCode::BAD_REQUEST,
      };
    }
    if let Some(dns) = &mut talk.dns {
      dns.answer = Some(code.to_string());
      dns.from = Some(from.name());
    }
  }

  /// Too much of the same. Whoever really asked can prove its address with TCP, and anybody else
  /// gets less than was sent in its name.
  fn over_tcp(mut self) -> Answer {
    self.finish.over_tcp = self.talk.protocol == Protocol::Udp;
    self.talk.status = StatusCode::TOO_MANY_REQUESTS;
    let code = match self.finish.over_tcp {
      true => Code::NOERROR,
      false => Code::REFUSED,
    };
    self.only(code)
  }
}

/// Looks for the answer to the question in these bytes.
pub(crate) fn ask(here: &Here, house: &Arc<dyn House>, client: &Client, bytes: &[u8]) -> Step {
  let counts = &here.server.counts;
  let asked = match Asked::read(bytes) {
    Ok(asked) => asked,
    Err(Unread::Silence) => return Step::Done(None),
    Err(Unread::Say(answer)) => {
      counts.add(From::Nobody, Code::FORMERR);
      return Step::Done(Some(answer));
    }
  };
  if asked.extended.is_some_and(|extended| extended.version > 0) {
    counts.add(From::Nobody, Code::FORMERR);
    return Step::Done(Some(limentin_dns::wrong_version(&asked)));
  }
  let (rooms, Some(stream)) = (&here.rooms, here.stream()) else {
    return Step::Done(None);
  };
  let address = client.between.client.ip().to_canonical();
  let mut talk = Talk::new(Some(Arc::clone(house)), stream, client.between.clone());
  talk.tls.clone_from(&client.tls);
  talk.received = u64::try_from(bytes.len()).unwrap_or(0);
  talk.dns = Some(DnsFacts::of(&asked, address));
  let (verdict, passes) = talk.decide(&**rooms, stream);
  let may_recurse = here.server.config.is_for(address);
  let mut question = Question {
    finish: Finish {
      can_recurse: may_recurse && stream.pool.is_some(),
      largest: client.is_datagram.then(|| asked.largest_datagram()),
      ..Finish::default()
    },
    here: here.clone(),
    talk,
    asked,
  };
  let pool = match verdict {
    Verdict::Pool(pool) => Some(pool),
    Verdict::Answer(text) => {
      let text = std::str::from_utf8(&text).unwrap_or_default();
      return Step::Done(match limentin_dns::answer_of_rule(text, &question.asked) {
        Some((bytes, code)) => question.done(bytes, code, From::Rule),
        None => question.only(Code::SERVFAIL),
      });
    }
    // Then there are only our own zones.
    Verdict::Refuse if question.talk.status == StatusCode::NOT_FOUND => None,
    Verdict::Refuse if question.talk.status == StatusCode::TOO_MANY_REQUESTS => {
      return Step::Done(question.over_tcp());
    }
    Verdict::Refuse => return Step::Done(question.only(Code::REFUSED)),
  };
  if question.asked.is_for_servers() {
    return Step::Done(question.only(Code::REFUSED));
  }
  let (server, asked) = (&question.here.server, &question.asked);
  if let Some(own) = own_answer(server, asked, &question.talk, &**rooms) {
    question.finish.is_for_subnet = own.is_for_subnet;
    let server = &question.here.server;
    let is_welcome = !client.is_datagram
      || server.may_pass(address, &question.asked, own.code, seconds_since_1970());
    if !is_welcome {
      server.counts.add_same();
      return Step::Done(question.over_tcp());
    }
    return Step::Done(question.done(own.bytes, own.code, From::Zone));
  }
  let Some(pool) = pool.filter(|_| may_recurse) else {
    return Step::Done(question.only(Code::REFUSED));
  };
  if let Some((bytes, code)) = question.asked.not_all() {
    return Step::Done(question.done(bytes, code, From::Rule));
  }
  match look(question, pool) {
    Ok(answer) => Step::Done(answer),
    Err(wait) => Step::Wait(Box::pin(async move {
      let answer = wait.run().await;
      drop(passes);
      answer
    })),
  }
}

fn seconds_since_1970() -> u64 {
  let time = SystemTime::now().duration_since(UNIX_EPOCH);
  time.map_or(0, |time| time.as_secs())
}

pub(crate) fn own_answer(
  server: &Server,
  asked: &Asked,
  talk: &Talk,
  rooms: &dyn Rooms,
) -> Option<Own> {
  let seen = Seen { talk, rooms };
  let client = talk.dns.as_ref().map(|dns| dns.client);
  let now = Now {
    is_up: &|name| {
      let (config, pools) = (rooms.config(), rooms.pools());
      let site = config.sites.iter().find(|site| site.name == *name);
      site.is_some_and(|site| rooms.dns().state(site, config, pools).takes_clients())
    },
    holds: &|when| when.holds(&seen, &mut Found::default()),
    client: client.unwrap_or_else(|| talk.between.client.ip()),
    time: seconds_since_1970(),
  };
  server.own_answer(asked, &now)
}

/// A question that a server has to answer first.
struct Wait {
  question: Question,
  waiting: Waiting,
  old: Option<Arc<Kept>>,
}

/// Looks among the answers that are there, and starts to ask if none of them is good.
fn look(question: Question, pool: Name) -> Result<Answer, Box<Wait>> {
  let cache = Arc::clone(&question.here.server.cache);
  let key = Key::of(&question.asked);
  let now = Instant::now();
  let start = |question: &Question| {
    let (waiting, asking) = cache.join(&key)?;
    if let Some(asking) = asking {
      tokio::spawn(ask_servers(
        question.here.clone(),
        question.talk.between.clone(),
        pool,
        question.asked.clone(),
        asking,
      ));
    }
    Some(waiting)
  };
  let old = match cache.look(&key, now) {
    Look::Fresh(kept, ends_soon) => {
      if ends_soon && !kept.is_left_alone(now) {
        start(&question);
      }
      return Ok(question.done(kept.bytes(now), kept.code, From::Cache));
    }
    Look::Old(kept) if kept.is_left_alone(now) => {
      return Ok(question.done(kept.bytes(now), kept.code, From::Stale));
    }
    Look::Old(kept) => Some(kept),
    Look::Nothing => None,
  };
  match (start(&question), old) {
    (Some(waiting), old) => Err(Box::new(Wait {
      question,
      waiting,
      old,
    })),
    (None, Some(old)) => Ok(question.done(old.bytes(now), old.code, From::Stale)),
    (None, None) => Ok(question.only(Code::SERVFAIL)),
  }
}

impl Wait {
  async fn run(self: Box<Self>) -> Answer {
    let Self {
      mut question,
      waiting,
      old,
    } = *self;
    let patience = if old.is_some() { PATIENCE } else { LONGEST };
    let outcome = timeout(patience, waiting.outcome()).await;
    let now = Instant::now();
    if let Ok(Outcome::Answer { kept, server }) = &outcome
      && (kept.is_good() || old.is_none())
    {
      question.talk.server = Some(server.to_string());
      question.talk.server_time = Some(question.talk.started.elapsed());
      return question.done(kept.bytes(now), kept.code, From::Server);
    }
    let Some(old) = old else {
      return question.only(Code::SERVFAIL);
    };
    if outcome.is_ok() {
      old.has_failed(now);
    }
    question.done(old.bytes(now), old.code, From::Stale)
  }
}

/// Asks one server after the other until one knows it, for all who wait.
async fn ask_servers(here: Here, between: Between, pool: Name, asked: Asked, asking: Asking) {
  let (Some(stream), Some(servers)) = (here.stream(), here.rooms.pools().get(&pool)) else {
    return asking.done(Outcome::Nothing);
  };
  // Nobody hears of this one. The questions that wait for it speak for themselves.
  let mut talk = Talk::new(None, stream, between);
  let (start, mut tried) = (Instant::now(), Vec::new());
  let mut last = None;
  while let Some(taken) = talk.take(servers, &tried).await {
    let to = To {
      address: taken.server().address,
      host: taken.server().host,
      first: &[],
      purpose: Purpose::Stream(None),
      client: Some(talk.between.client),
    };
    tried.push(to.address);
    let lines = &here.rooms.dns().lines;
    let one = ask_one(servers, &pool, lines, to, &asked);
    match timeout(stream.datagrams.answer_timeout, one).await {
      Ok(Ok(reply)) => {
        taken.answered(StatusCode::OK);
        let cache = &here.server.cache;
        if let Some(kept) = limentin_dns::keep(&reply, &asked, cache, Instant::now()) {
          let is_good = kept.is_good();
          last = Some(Outcome::Answer {
            kept: Arc::new(kept),
            server: taken.label().into(),
          });
          if is_good {
            break;
          }
        }
      }
      Ok(Err(error)) => {
        talk.server_failed(&taken, StatusCode::BAD_GATEWAY, &error.to_string());
      }
      Err(_) => talk.server_failed(&taken, StatusCode::GATEWAY_TIMEOUT, "no answer in time"),
    }
    if !may_try_again(servers, &tried, start) {
      break;
    }
  }
  asking.done(last.unwrap_or(Outcome::Nothing));
}

type Reply = limentin_dns::Reply<'static>;

async fn ask_one(
  pool: &Pool,
  name: &Name,
  lines: &Lines,
  to: To<'_>,
  asked: &Asked,
) -> io::Result<Reply> {
  let dial = pool.dial();
  // Whoever can guess the number and the port can answer instead of the server.
  let mut id = [0; 2];
  getrandom::fill(&mut id).map_err(io::Error::other)?;
  let id = u16::from_be_bytes(id);
  let question = limentin_dns::ask(asked, id);
  if dial.tls.is_none() {
    let socket = dial.open_udp(to.address, to.client)?;
    socket.send(&question).await?;
    let mut bytes = [0; LARGEST];
    loop {
      let length = socket.recv(&mut bytes).await?;
      let answer = bytes.get(..length).unwrap_or_default();
      // Anything else may come from somebody who guesses.
      if let Some(reply) = limentin_dns::read_answer(answer, id, asked) {
        if !limentin_dns::is_cut(answer) {
          return Ok(reply);
        }
        break;
      }
    }
  }
  let mut message = Vec::with_capacity(question.len() + 2);
  message.extend(u16::try_from(question.len()).unwrap_or(0).to_be_bytes());
  message.extend(question);
  let address = to.address;
  if let Some(mut wire) = lines.take(name, address)
    && let Ok(answer) = over(&mut wire, &message).await
    && let Some(reply) = limentin_dns::read_answer(&answer, id, asked)
  {
    lines.keep(name, address, wire);
    return Ok(reply);
  }
  let mut wire = connect(dial, to).await?;
  let answer = over(&mut wire, &message).await?;
  let reply = limentin_dns::read_answer(&answer, id, asked);
  let reply = reply.ok_or_else(|| io::Error::other("it answers something else"))?;
  lines.keep(name, address, wire);
  Ok(reply)
}

async fn connect(dial: &Dial, to: To<'_>) -> io::Result<Wire> {
  Ok(Box::pin(dial.connect(to)).await?.stream)
}

/// A message over TCP has its length in front.
async fn over(wire: &mut Wire, message: &[u8]) -> io::Result<Vec<u8>> {
  wire.write_all(message).await?;
  wire.flush().await?;
  let length = wire.read_u16().await?;
  let mut answer = vec![0; usize::from(length)];
  wire.read_exact(&mut answer).await?;
  Ok(answer)
}

/// Serves a client over TCP or TLS until it leaves.
pub(crate) async fn serve<S>(
  client: S,
  about: Client,
  mut here: Here,
  house: Arc<dyn House>,
  outdated: impl Future<Output = ()> + Send,
) where
  S: AsyncRead + AsyncWrite + Unpin + Send,
{
  let idle = here.stream().map_or(Duration::ZERO, |stream| stream.idle);
  let (mut reader, mut writer) = tokio::io::split(client);
  let mut outdated = std::pin::pin!(outdated);
  let mut came = BytesMut::new();
  let mut waiting = JoinSet::new();
  let mut has_ended = false;
  let mut last = tokio::time::Instant::now();
  loop {
    while waiting.len() < MOST_WAITING
      && let Some(question) = next_message(&mut came)
    {
      if here.renew(&*house).is_none() {
        return;
      }
      match ask(&here, &house, &about, &question) {
        Step::Wait(wait) => {
          waiting.spawn(wait);
        }
        Step::Done(answer) => {
          if send(&mut writer, answer, idle).await.is_err() {
            return;
          }
        }
      }
    }
    if has_ended && waiting.is_empty() {
      let _ = timeout(idle, writer.shutdown()).await;
      return;
    }
    let may_read = !has_ended && waiting.len() < MOST_WAITING;
    tokio::select! {
      () = &mut outdated => return,
      read = reader.read_buf(&mut came), if may_read => match read {
        Ok(0) => has_ended = true,
        Ok(_) => last = tokio::time::Instant::now(),
        Err(_) => return,
      },
      Some(answer) = waiting.join_next(), if !waiting.is_empty() => {
        last = tokio::time::Instant::now();
        if send(&mut writer, answer.unwrap_or_default(), idle).await.is_err() {
          return;
        }
      }
      () = sleep_until(last + idle), if waiting.is_empty() => return,
    }
  }
}

fn next_message(came: &mut BytesMut) -> Option<Bytes> {
  let length = usize::from(u16::from_be_bytes(*came.first_chunk()?));
  if came.len() < length + 2 {
    return None;
  }
  came.advance(2);
  Some(came.split_to(length).freeze())
}

async fn send(
  writer: &mut (impl AsyncWrite + Unpin),
  answer: Answer,
  patience: Duration,
) -> io::Result<()> {
  let Some(answer) = answer else {
    // Over TCP, silence would leave the client waiting for ever.
    return Err(io::ErrorKind::InvalidData.into());
  };
  let length = u16::try_from(answer.len()).map_err(io::Error::other)?;
  let mut message = Vec::with_capacity(answer.len() + 2);
  message.extend(length.to_be_bytes());
  message.extend(answer);
  let write = async {
    writer.write_all(&message).await?;
    writer.flush().await
  };
  let sent = timeout(patience, write).await;
  sent.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// The answer to a question that came with HTTPS.
pub(crate) async fn answer(
  house: &Arc<dyn House>,
  name: &Name,
  between: Between,
  tls: Option<TlsFacts>,
  bytes: &[u8],
) -> Option<Vec<u8>> {
  let rooms = house.rooms();
  let any = |protocol| Here::find(&rooms, name, protocol);
  let here = any(Protocol::Tcp).or_else(|| any(Protocol::Udp))?;
  if !here.stream()?.enabled {
    return None;
  }
  let client = Client {
    between,
    tls,
    is_datagram: false,
  };
  match ask(&here, house, &client, bytes) {
    Step::Done(answer) => answer,
    Step::Wait(wait) => wait.await,
  }
}
