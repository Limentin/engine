//! A request on its way to the servers of a pool, until one of them answers.

use std::io;
use std::task::Poll;
use std::time::{Duration, Instant};

use http::{HeaderMap, StatusCode, header};
use limentin_base::Place;
use limentin_config::{Retry, Route, VirtualServer};
use limentin_http::{ChangeFields, Packer};
use limentin_upstream::{Ask, Pool, SendError, Stream, Taken, Wires};
use limentin_workers::Buffer;
use tokio::time::sleep;

use crate::answer::{Framing, Head, write_header, write_headers};
use crate::head::{Ends, LARGEST_HEAD, read_answer, room};
use crate::io::{poll_read, send};
use crate::rules::{Own, Visit, unavailable};
use crate::visit::Trip;
use crate::way::Way;
use crate::{Client, Rooms};

/// Open connections to try for one request, before a new one is opened.
const MOST_REUSED: usize = 3;
/// The longest pause between two tries.
const LONGEST_PAUSE: Duration = Duration::from_secs(10);
/// Answers that only say that another one follows.
const MOST_PRELIMINARY: usize = 16;

/// A server has begun to answer. What came after the head is in `buffer`.
pub struct Got {
  pub stream: Stream,
  pub place: Place,
  pub buffer: Buffer,
  pub ends: Ends,
  /// Whether the connection can have another request.
  pub is_reusable: bool,
  pub taken: Taken,
  /// Packs the body on its way to the client.
  pub packer: Option<Packer>,
}

/// How an answer goes on after its head.
struct Heard {
  buffer: Buffer,
  ends: Ends,
  is_reusable: bool,
  packer: Option<Packer>,
}

pub enum Failure {
  /// What the client gets.
  Own(Own),
  /// It is gone.
  Left,
}

/// Why a server gave no answer.
enum Trouble {
  Connect(SendError),
  /// It closed a connection that was waiting for us, and didn't say anything.
  Stale,
  Broken(String),
  Silent,
  /// It answered with a switch to another protocol, which we never asked for.
  Switched,
  ClientLeft,
}

pub struct Question<'a, 'q> {
  pub rooms: &'a dyn Rooms,
  pub server: &'a VirtualServer,
  pub route: &'a Route,
  pub pool: &'a Pool,
  pub wires: &'a Wires,
  pub path: &'q str,
  pub body: &'a [u8],
  /// How long a server may stay silent.
  pub idle: Duration,
  /// When it went on its way.
  pub since: Instant,
  pub trip: &'q Trip<'a>,
}

/// Before the next try, after `tries` of them. A part of it is random, so that many requests that
/// failed together don't come back together.
fn pause(first: Duration, tries: u32) -> Duration {
  let doubled = 1_u32
    .checked_shl(tries.saturating_sub(1))
    .unwrap_or(u32::MAX);
  let longest = first.saturating_mul(doubled).min(LONGEST_PAUSE);
  longest.mul_f64(0.75 + fastrand::f64() / 4.0)
}

impl<'a> Question<'a, '_> {
  /// Asks one server after the other. Once one has answered, `out` has the head for the client.
  pub async fn ask<W: Way>(
    &self,
    visit: &mut Visit<'a>,
    client: &mut Client<'_, W>,
    out: &mut Buffer,
  ) -> Result<Got, Failure> {
    let mut request = Buffer::default();
    self.write_request(visit, &mut request);
    let retry: &Retry = self.pool.retry();
    let hash = self.pool.hash_key(&visit.known);
    let hash = hash.as_deref();
    let (mut tried, mut tries, start) = (Vec::new(), 0, self.since);
    // What the client gets if no other server can do better.
    let mut last = None;
    loop {
      let mut taken = self.take(visit, &tried, hash).await;
      if taken.is_none() && retry.again && !tried.is_empty() {
        tried.clear();
        taken = self.take(visit, &tried, hash).await;
      }
      let Some(taken) = taken else {
        let last = last.unwrap_or_else(|| visit.refuse(unavailable(self.server)));
        return Err(Failure::Own(last));
      };
      tries += 1;
      let trouble = match self.try_once(visit, client, &request, &taken, out).await {
        Ok((stream, heard)) => {
          return Ok(Got {
            stream,
            place: taken.address(),
            buffer: heard.buffer,
            ends: heard.ends,
            is_reusable: heard.is_reusable,
            packer: heard.packer,
            taken,
          });
        }
        Err(Trouble::ClientLeft) => return Err(Failure::Left),
        Err(trouble) => trouble,
      };
      tried.push(taken.address());
      taken.failed();
      // A request that may have had an effect is never sent twice.
      let is_repeatable = visit.known.request.method.is_idempotent();
      let (what, may_repeat) = match &trouble {
        Trouble::Connect(error) => (error.to_string(), true),
        Trouble::Stale => ("it closed the connection".to_owned(), is_repeatable),
        Trouble::Broken(why) => (why.clone(), is_repeatable),
        Trouble::Switched => (
          "it switched the protocol without being asked".to_owned(),
          false,
        ),
        _ => ("no answer in time".to_owned(), false),
      };
      let own = match trouble {
        Trouble::Silent => Own::failure(StatusCode::GATEWAY_TIMEOUT, "the backend did not answer"),
        _ => Own::failure(StatusCode::BAD_GATEWAY, "the backend could not answer"),
      };
      visit.known.refusal = Some(taken.went_wrong(&what));
      let more = tries < retry.attempts && start.elapsed() < retry.within;
      if !(more && may_repeat && self.pool.may_try_again()) {
        return Err(Failure::Own(own));
      }
      last = Some(own);
      drop(taken);
      if !retry.pause.is_zero() {
        Box::pin(sleep(pause(retry.pause, tries))).await;
      }
    }
  }

  async fn take(&self, visit: &Visit<'_>, tried: &[Place], hash: Option<&str>) -> Option<Taken> {
    // `Plan` keeps out the pools that want to see a header.
    let headers = HeaderMap::new();
    let ask = Ask {
      client: visit.known.client,
      path: self.path.split('?').next().unwrap_or_default(),
      headers: &headers,
      tried,
      only: None,
      key: None,
      hash,
      scores: None,
    };
    self.pool.take(&ask).await.ok()
  }

  fn write_request(&self, visit: &Visit<'_>, to: &mut Buffer) {
    to.add(visit.known.request.method.as_str().as_bytes());
    to.add(b" ");
    to.add(self.path.as_bytes());
    to.add(b" HTTP/1.1\r\n");
    let sent = visit.known.request.bytes;
    write_headers(visit.known.headers, visit.left, sent, to);
    for (name, value) in &visit.own {
      write_header(name.as_str(), value.as_bytes(), to);
    }
    to.add(b"\r\n");
    to.add(self.body);
  }

  async fn try_once<W: Way>(
    &self,
    visit: &mut Visit<'a>,
    client: &mut Client<'_, W>,
    request: &Buffer,
    taken: &Taken,
    out: &mut Buffer,
  ) -> Result<(Stream, Heard), Trouble> {
    let is_idempotent = visit.known.request.method.is_idempotent();
    let mut reused = 0;
    loop {
      let known = (reused < MOST_REUSED).then(|| self.wires.take(taken.address()));
      let (mut stream, is_new) = match known.flatten() {
        Some(stream) => (stream, false),
        None => {
          let connect = Box::pin(self.wires.connect(taken.server()));
          (connect.await.map_err(Trouble::Connect)?, true)
        }
      };
      let pieces = [request.bytes(), &[], &[]];
      let sent = send(&mut stream, client.clock, self.idle, pieces).await;
      // A server may answer and close before it has read everything, so the answer counts first.
      let answer = self.read_head(visit, client, &mut stream, taken, out);
      match (answer.await, sent) {
        (Ok(mut heard), sent) => {
          heard.is_reusable &= sent.is_ok();
          return Ok((stream, heard));
        }
        (Err(Trouble::Stale), _) if !is_new && is_idempotent => reused += 1,
        (Err(Trouble::Stale), Err(error)) => return Err(Trouble::Broken(error.to_string())),
        (Err(trouble), _) => return Err(trouble),
      }
    }
  }

  /// Waits for the head of the answer and writes the one for the client.
  async fn read_head<W: Way>(
    &self,
    visit: &mut Visit<'a>,
    client: &mut Client<'_, W>,
    stream: &mut Stream,
    taken: &Taken,
    out: &mut Buffer,
  ) -> Result<Heard, Trouble> {
    let mut buffer = Buffer::large();
    let mut preliminary = 0;
    loop {
      match self.look(visit, client, taken, &mut buffer, out)? {
        Look::More => {}
        Look::Preliminary => {
          preliminary += 1;
          if preliminary > MOST_PRELIMINARY {
            return Err(Trouble::Broken("it never really answers".to_owned()));
          }
          continue;
        }
        Look::Head(ends, is_reusable, packer) => {
          return Ok(Heard {
            buffer,
            ends,
            is_reusable,
            packer,
          });
        }
      }
      if buffer.is_full() {
        let size = buffer.bytes().len();
        if size >= LARGEST_HEAD {
          return Err(Trouble::Broken("its answer has a long head".to_owned()));
        }
        buffer.make_room(LARGEST_HEAD.min(size * 2));
      }
      let is_first = buffer.is_empty() && preliminary == 0;
      match client.read_from(stream, self.idle, &mut buffer).await {
        Event::Came(Ok(0)) if is_first => return Err(Trouble::Stale),
        Event::Came(Ok(0)) => {
          return Err(Trouble::Broken("its answer broke off".to_owned()));
        }
        Event::Came(Ok(_)) => {}
        Event::Came(Err(_)) if is_first => return Err(Trouble::Stale),
        Event::Came(Err(error)) => return Err(Trouble::Broken(error.to_string())),
        Event::Late => return Err(Trouble::Silent),
        Event::ClientLeft => return Err(Trouble::ClientLeft),
      }
    }
  }

  fn look<W: Way>(
    &self,
    visit: &mut Visit<'a>,
    client: &mut Client<'_, W>,
    taken: &Taken,
    buffer: &mut Buffer,
    out: &mut Buffer,
  ) -> Result<Look, Trouble> {
    if buffer.is_empty() {
      return Ok(Look::More);
    }
    let method = &visit.known.request.method;
    let mut headers = room();
    let answer = read_answer(buffer.bytes(), &mut headers, method);
    let Some(answer) = answer.map_err(|why| Trouble::Broken(why.to_owned()))? else {
      return Ok(Look::More);
    };
    let size = answer.size;
    if answer.status == 101 {
      return Err(Trouble::Switched);
    }
    let status = StatusCode::from_u16(answer.status);
    let status = status.map_err(|_| Trouble::Broken("its answer has no real status".to_owned()))?;
    if status.is_informational() {
      buffer.used(size);
      return Ok(Look::Preliminary);
    }
    taken.answered(status);
    visit.known.server_time = Some(self.since.elapsed());
    let mut head = Head {
      status,
      sent: answer.headers,
      bytes: buffer.bytes(),
      left: answer.left,
      own: Vec::new(),
    };
    self.finish(visit, taken, &mut head);
    let length = match answer.ends {
      Ends::AtOnce => Some(0),
      Ends::After(length) => Some(length),
      Ends::Chunked | Ends::WithTheConnection => None,
    };
    let packing = self.trip.fit(visit, &mut head, length);
    let packer = packing.map(|(coding, level)| Packer::new(coding, level, length));
    let packer = packer.transpose();
    let packer = packer.map_err(|error| Trouble::Broken(error.to_string()))?;
    let framing = match answer.ends {
      _ if packer.is_some() => Framing::Unknown,
      Ends::Chunked | Ends::WithTheConnection => Framing::Unknown,
      Ends::AtOnce | Ends::After(0) => Framing::Nothing,
      Ends::After(_) => Framing::Said,
    };
    let begun = client.way.begin(&head, framing, answer.has_date, out);
    begun.map_err(|_| Trouble::ClientLeft)?;
    let ends = answer.ends;
    let is_reusable = !answer.is_last && ends != Ends::WithTheConnection;
    buffer.used(size);
    Ok(Look::Head(ends, is_reusable, packer))
  }

  fn finish(&self, visit: &mut Visit<'a>, taken: &Taken, head: &mut Head<'_>) {
    let plan = self.rooms.plan();
    if plan.reads_server {
      visit.known.server = Some(taken.label().to_owned());
    }
    let lists = [self.server.rules.as_slice(), &self.route.rules];
    let prefix = match self.route.strip_prefix && !visit.is_rewritten {
      true => self.route.prefix(),
      false => "",
    };
    finish(self.rooms, visit, lists, prefix, Some(taken), head);
  }
}

/// Runs the rules about an answer, and remembers what the logs want to know of it.
pub fn finish<'a>(
  rooms: &dyn Rooms,
  visit: &mut Visit<'a>,
  lists: [&'a [limentin_config::Rule]; 2],
  prefix: &str,
  taken: Option<&Taken>,
  head: &mut Head<'_>,
) {
  let reads_headers = rooms.plan().reads_answer_headers;
  visit.known.answer_headers = reads_headers.then(|| head.collect());
  visit.finish(lists, prefix, taken, head);
  let between = visit.known.between;
  if let Some(alt_svc) = between.alt_svc.filter(|_| between.tls.is_some())
    && !head.has(&header::ALT_SVC)
  {
    head.add(&header::ALT_SVC, alt_svc.clone());
  }
  visit.known.status = Some(head.status);
  if reads_headers {
    visit.known.answer_headers = Some(head.collect());
  }
}

enum Look {
  More,
  /// There was one that doesn't count.
  Preliminary,
  /// How its body ends, and whether the connection can have another request after it, and
  /// what packs it.
  Head(Ends, bool, Option<Packer>),
}

pub enum Event {
  Came(io::Result<usize>),
  Late,
  ClientLeft,
}

impl<W: Way> Client<'_, W> {
  /// Reads from a server, and notices when the client doesn't wait any more.
  pub async fn read_from(
    &mut self,
    server: &mut Stream,
    limit: Duration,
    buffer: &mut Buffer,
  ) -> Event {
    let way = &mut self.way;
    let read = self.clock.within(limit, |cx| {
      if let Poll::Ready(result) = poll_read(server, cx, buffer) {
        return Poll::Ready(Event::Came(result));
      }
      way.poll_left(cx).map(|()| Event::ClientLeft)
    });
    read.await.unwrap_or(Event::Late)
  }
}
