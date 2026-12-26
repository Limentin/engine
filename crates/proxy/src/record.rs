//! What is left to do when a request is over: its line in the logs, its numbers and its trace.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use limentin_base::Name;
use limentin_config::{Condition, Config, SECRETS};
use limentin_expression::{Facts, Found};
use limentin_http::Body;
use limentin_observe::{Connections, Fact, Kind, Logs, Requests, Span, mask_header, mask_query};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::facts::{End, Known};
use crate::session::Totals;
use crate::snapshot::Snapshot;
use crate::talk::{Seen, Talk};

/// Spans that may wait for the next message to the collector.
const WAITING_SPANS: usize = 10_000;
/// The most of a body that a capture shows.
pub const CAPTURED_BODY: usize = 4096;

/// What the client left behind with, as NGINX logs it, when it didn't wait for an answer.
const NOBODY_THERE: u16 = 499;

/// Everything that watches requests. It stays when the config changes, except the logs.
pub struct Observer {
  pub logs: Logs,
  pub spans: Arc<Spans>,
  pub captures: Arc<Captures>,
  requests: HashMap<Name, Arc<Requests>>,
  /// For requests that no virtual server took.
  others: Arc<Requests>,
  pub sessions: Arc<Totals>,
  connections: HashMap<Name, Arc<Connections>>,
}

impl Observer {
  /// # Errors
  /// When the file of a log can't be opened.
  pub fn new(config: &Config, before: Option<&Self>) -> Result<Self, String> {
    let numbers = |name: &Name| {
      let known = before.and_then(|before| before.requests.get(name));
      (name.clone(), known.cloned().unwrap_or_default())
    };
    let of_stream = |name: &Name| {
      let known = before.and_then(|before| before.connections.get(name));
      (name.clone(), known.cloned().unwrap_or_default())
    };
    let servers = config.virtual_servers.iter();
    let streams = config.streams.iter();
    Ok(Self {
      connections: streams.map(|stream| of_stream(&stream.name)).collect(),
      logs: Logs::new(&config.access_logs, before.map(|before| &before.logs))?,
      spans: before
        .map(|before| Arc::clone(&before.spans))
        .unwrap_or_default(),
      captures: before
        .map(|before| Arc::clone(&before.captures))
        .unwrap_or_default(),
      sessions: before
        .map(|before| Arc::clone(&before.sessions))
        .unwrap_or_default(),
      requests: servers.map(|server| numbers(&server.name)).collect(),
      others: before
        .map(|before| Arc::clone(&before.others))
        .unwrap_or_default(),
    })
  }

  /// The numbers of each virtual server, and of what none of them took.
  pub fn requests(&self) -> Vec<(&str, &Requests)> {
    let servers = self.requests.iter();
    let mut all: Vec<_> = servers.map(|(name, one)| (name.as_str(), &**one)).collect();
    all.sort_unstable_by_key(|(name, _)| *name);
    all.push(("", &self.others));
    all
  }

  /// The numbers of each stream.
  pub fn connections(&self) -> Vec<(&str, &Connections)> {
    let streams = self.connections.iter();
    let mut all: Vec<_> = streams.map(|(name, one)| (name.as_str(), &**one)).collect();
    all.sort_unstable_by_key(|(name, _)| *name);
    all
  }
}

/// Finished steps of traces, until the next message to the collector.
#[derive(Default)]
pub struct Spans {
  waiting: Mutex<Vec<Span>>,
  lost: AtomicUsize,
}

impl Spans {
  pub fn add(&self, span: Span) {
    let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
    if waiting.len() < WAITING_SPANS {
      waiting.push(span);
    } else {
      self.lost.fetch_add(1, Ordering::Relaxed);
    }
  }

  pub fn take(&self) -> Vec<Span> {
    std::mem::take(&mut *self.waiting.lock().unwrap_or_else(PoisonError::into_inner))
  }

  pub fn lost(&self) -> usize {
    self.lost.load(Ordering::Relaxed)
  }

  /// They didn't reach the collector.
  pub fn lose(&self, count: usize) {
    self.lost.fetch_add(count, Ordering::Relaxed);
  }
}

/// People who look at some requests as they come.
#[derive(Default)]
pub struct Captures {
  /// How many there are, so that nobody has to look when there is none.
  count: AtomicUsize,
  all: Mutex<Vec<Capture>>,
}

struct Capture {
  when: Option<Condition>,
  bodies: bool,
  left: usize,
  sender: UnboundedSender<String>,
}

impl Captures {
  /// Each message is one request in JSON. The channel ends after `count` of them, and dropping it
  /// ends the capture.
  pub fn start(
    &self,
    when: Option<Condition>,
    count: usize,
    bodies: bool,
  ) -> UnboundedReceiver<String> {
    let (sender, receiver) = unbounded_channel();
    let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
    all.push(Capture {
      when,
      bodies,
      left: count,
      sender,
    });
    self.count.store(all.len(), Ordering::Relaxed);
    receiver
  }

  pub fn is_empty(&self) -> bool {
    self.count.load(Ordering::Relaxed) == 0
  }

  fn show(&self, facts: &impl Facts, picture: impl Fn(bool) -> Value) {
    let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
    for capture in &mut *all {
      let when = capture.when.as_ref();
      if capture.left > 0 && when.is_none_or(|when| when.holds(facts, &mut Found::default())) {
        capture.left -= 1;
        let _ = capture.sender.send(picture(capture.bodies).to_string());
      }
    }
    all.retain(|capture| capture.left > 0 && !capture.sender.is_closed());
    self.count.store(all.len(), Ordering::Relaxed);
  }
}

/// A request as one person sees it who looks for an error.
fn picture(known: &Known, bodies: bool) -> Value {
  let names = SECRETS.map(str::to_owned);
  let headers = |headers: &HeaderMap| {
    let mut all = Map::new();
    for (name, value) in headers {
      let value = match mask_header(name.as_str(), &names) {
        true => "***".into(),
        false => String::from_utf8_lossy(value.as_bytes()),
      };
      match all.get_mut(name.as_str()) {
        Some(Value::String(before)) => {
          before.push_str(", ");
          before.push_str(&value);
        }
        _ => drop(all.insert(name.to_string(), value.into())),
      }
    }
    all
  };
  let text = |body: &Bytes| String::from_utf8_lossy(body).into_owned();
  let end = known.end.as_ref();
  let query = known.sent_query.as_deref();
  json!({
    "id": known.request_id(),
    "client": known.client.to_string(),
    "virtual_server": known.virtual_server.as_ref().map(Name::as_str),
    "route": known.route,
    "request": {
      "method": known.method.as_str(),
      "host": known.host,
      "path": known.sent_path,
      "query": query.map(|query| mask_query(query, &names)),
      "headers": headers(&known.headers),
      "body": known.body_start.as_ref().filter(|_| bodies).map(text),
    },
    "to_backend": known.to_backend.as_ref().map(|(path, all)| json!({
      "path": match path.split_once('?') {
        Some((path, query)) => format!("{path}?{}", mask_query(query, &names)),
        None => path.clone(),
      },
      "headers": headers(all),
    })),
    "answer": known.answer.as_ref().map(|answer| json!({
      "status": answer.status.as_u16(),
      "server": answer.server,
      "headers": headers(&answer.headers),
      "body": end.filter(|_| bodies).map(|end| text(&end.body_start)),
    })),
    "milliseconds": known.started.elapsed().as_millis(),
  })
}

fn picture_of_talk(talk: &Talk) -> Value {
  let host = talk.tls.as_ref().and_then(|tls| tls.host.as_deref());
  let hello = talk.hello.as_ref();
  json!({
    "id": talk.id(),
    "client": talk.between.client.to_string(),
    "stream": talk.stream.as_str(),
    "protocol": talk.protocol.name(),
    "address": talk.between.local.to_string(),
    "tls_host": host.or_else(|| hello?.host.as_deref()),
    "status": talk.status.as_u16(),
    "server": talk.server,
    "bytes_received": talk.received,
    "bytes_sent": talk.sent,
    "finished": talk.finished,
    "milliseconds": talk.started.elapsed().as_millis(),
  })
}

/// The same for a connection or a session of a stream.
pub fn talk_is_over(snapshot: &Snapshot, talk: &Talk) {
  let observer = &snapshot.observer;
  if let Some(numbers) = observer.connections.get(&talk.stream) {
    let time = talk.started.elapsed();
    numbers.add(talk.status, time, talk.received, talk.sent);
  }
  let seen = Seen { talk, snapshot };
  if !observer.logs.is_empty() {
    observer.logs.write(&seen, Some(&talk.stream));
  }
  if !observer.captures.is_empty() {
    observer.captures.show(&seen, |_| picture_of_talk(talk));
  }
}

/// Called once for each request, whatever became of it.
pub fn request_is_over(known: &Known) {
  let observer = &known.snapshot.observer;
  let time = known.started.elapsed();
  let left = StatusCode::from_u16(NOBODY_THERE).unwrap_or_default();
  let status = known.answer.as_ref().map_or(left, |answer| answer.status);
  let (bytes, finished) = known
    .end
    .as_ref()
    .map_or((0, false), |end| (end.bytes, end.finished));
  let name = known.virtual_server.as_ref();
  let numbers = name.and_then(|name| observer.requests.get(name));
  numbers
    .unwrap_or(&observer.others)
    .add(status, time, bytes, finished);
  if !observer.logs.is_empty() {
    observer.logs.write(known, name);
  }
  if !observer.captures.is_empty() {
    let picture = |bodies| picture(known, bodies);
    observer.captures.show(known, picture);
  }
  if known.snapshot.config.traces.is_some() {
    let (context, parent) = known.trace();
    if context.sampled {
      observer.spans.add(Span {
        context,
        parent,
        kind: Kind::Server,
        name: match &known.route {
          Some(route) => format!("{} {route}", known.method),
          None => known.method.to_string(),
        },
        start: before_now(time),
        end: SystemTime::now(),
        is_error: status.is_server_error(),
        facts: vec![
          ("http.request.method", known.method.to_string().into()),
          ("url.path", known.sent_path.clone().into()),
          ("server.address", known.host.clone().into()),
          ("client.address", known.client.to_string().into()),
          ("http.response.status_code", status.as_u16().into()),
          (
            "limentin.virtual_server",
            Fact::Text(name.map(Name::to_string).unwrap_or_default()),
          ),
        ],
      });
    }
  }
}

pub fn before_now(time: Duration) -> SystemTime {
  let now = SystemTime::now();
  now.checked_sub(time).unwrap_or(now)
}

/// The same body, which tells the end of its request. `known` goes when the body goes.
pub fn tell_the_end(body: Body, mut known: Known) -> Body {
  let keep = !known.snapshot.observer.captures.is_empty();
  known.end = Some(End {
    bytes: 0,
    finished: body.is_end_stream(),
    body_start: Bytes::new(),
  });
  Told { body, known, keep }.boxed_unsync()
}

struct Told {
  body: Body,
  known: Known,
  /// Whether somebody wants to see how the body starts.
  keep: bool,
}

impl HttpBody for Told {
  type Data = Bytes;
  type Error = Box<dyn std::error::Error + Send + Sync>;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
    let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
    let is_over = frame.is_none() || self.body.is_end_stream();
    let keep = self.keep;
    if let Some(end) = &mut self.known.end {
      if let Some(Ok(frame)) = &frame
        && let Some(data) = frame.data_ref()
      {
        end.bytes += u64::try_from(data.len()).unwrap_or(0);
        if keep && end.body_start.is_empty() {
          end.body_start = data.slice(..data.len().min(CAPTURED_BODY));
        }
      }
      end.finished = is_over && !matches!(frame, Some(Err(_)));
    }
    Poll::Ready(frame)
  }

  fn is_end_stream(&self) -> bool {
    self.body.is_end_stream()
  }

  fn size_hint(&self) -> SizeHint {
    self.body.size_hint()
  }
}
