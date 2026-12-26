//! Where plugins take part: in the rules of a request, in the messages of a WebSocket and in the
//! bytes of a TCP connection.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::uri::PathAndQuery;
use http::{Method, Request, Response, StatusCode, header};
use limentin_base::Name;
use limentin_expression::{Facts, Found};
use limentin_http::{Body, Direction, Kind, full, is_grpc, limit_idle, read_ahead};
use limentin_plugin_host::{
  Called, Caller, Change, Facts as Known, From, Message, Next, Plugin, Step, Visit as OfPlugin,
};
use limentin_request::{clean_path, merge_slashes};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use crate::calls::Announcer;
use crate::exchange::{Exchange, Way};
use crate::gateway::Gateway;
use crate::reply::{Failure, Reply};
use crate::snapshot::Snapshot;
use crate::talk::{Seen, Talk};
use crate::visit::{Visit, join};

/// Which config a plugin asks other services with.
enum Source {
  Snapshot(Arc<Snapshot>),
  /// A connection may live long, and must not keep an old config alive.
  Gateway(Arc<Gateway>),
}

struct Asker {
  source: Source,
  way: Way,
}

impl Caller for Asker {
  fn call<'a>(&'a self, pool: &'a Name, request: Request<Bytes>, most: usize) -> Called<'a> {
    Box::pin(self.ask(pool, request, most))
  }
}

impl Asker {
  async fn ask(
    &self,
    pool: &Name,
    request: Request<Bytes>,
    most: usize,
  ) -> Result<Response<Bytes>, String> {
    let snapshot = match &self.source {
      Source::Snapshot(snapshot) => Arc::clone(snapshot),
      Source::Gateway(gateway) => gateway.snapshot(),
    };
    let (mut parts, body) = request.into_parts();
    if !parts.headers.contains_key(header::HOST) {
      let host = pool.as_str().parse();
      let host = host.map_err(|_| "the pool can't be a host")?;
      parts.headers.insert(header::HOST, host);
    }
    let path = parts.uri.path_and_query().cloned();
    let path = path.unwrap_or_else(|| PathAndQuery::from_static("/"));
    let way = Way {
      only: None,
      one_try: None,
      websocket: false,
      ..self.way
    };
    let exchange = Exchange::new(&snapshot, pool, &parts, &path, full(body), way);
    let nobody = Failure::new(StatusCode::SERVICE_UNAVAILABLE, "no server is available");
    let run = exchange.ok_or("there is no such pool")?.run(nobody).await;
    let (response, _taken) = run.map_err(|failure| failure.text)?;
    let (parts, body) = response.into_parts();
    let read = read_ahead(limit_idle(body, way.idle), most).await;
    let read = read.map_err(|error| error.to_string())?;
    let whole = read
      .whole
      .ok_or("the answer is longer than the plugin may have")?;
    Ok(Response::from_parts(parts, whole))
  }
}

fn facts(plugin: &Plugin, known: &impl Facts) -> Known {
  let fill = |text: &limentin_config::Template| text.fill(known, &Found::default()).into_owned();
  let facts = plugin.facts().iter();
  facts
    .map(|(name, text)| (name.clone(), fill(text)))
    .collect()
}

fn failed() -> Failure {
  Failure::new(StatusCode::INTERNAL_SERVER_ERROR, "a plugin failed")
}

fn wants_later(plugin: &OfPlugin) -> bool {
  [
    Step::Answer,
    Step::AnswerBody,
    Step::TextMessages,
    Step::BinaryMessages,
  ]
  .into_iter()
  .any(|step| plugin.wants(step))
}

/// Whether the gateway has to read the messages of a WebSocket.
pub fn want_messages(plugins: &[OfPlugin]) -> bool {
  let wants = |step| plugins.iter().any(|plugin| plugin.wants(step));
  wants(Step::TextMessages) || wants(Step::BinaryMessages)
}

impl Visit<'_> {
  /// Lets a plugin see the request. The ones that also want to see the answer wait for it.
  pub async fn run_plugin(&mut self, name: &Name) -> Result<Option<Reply>, Failure> {
    let Some(opened) = self.open_plugin(name).await? else {
      return Ok(None);
    };
    if opened.wants(Step::Request) {
      let message = Message {
        method: self.parts.method.clone(),
        path: join(&self.known.path, self.known.query.as_deref())?.to_string(),
        status: None,
        headers: std::mem::take(&mut self.parts.headers),
        body: std::mem::replace(&mut self.body, full("")),
        pool: None,
        has_new_body: false,
      };
      let path = message.path.clone();
      let facts = facts(opened.plugin(), &self.known);
      let done = opened.request(message, facts).await;
      let message = done.message.ok_or_else(failed)?;
      self.take_back(message, &path)?;
      match done.next {
        Ok(Next::GoOn) => {}
        Ok(Next::Leave) => return Ok(None),
        Ok(Next::Answer(answer)) => return Ok(Some(Reply::own(answer.map(full)))),
        Err(_) if opened.plugin().config.pass_on_failure => return Ok(None),
        Err(_) => return Err(failed()),
      }
    }
    if opened.wants(Step::RequestBody) && !self.way.websocket {
      let body = std::mem::replace(&mut self.body, full(""));
      self.body = opened.change_request(body);
      self.parts.headers.remove(header::CONTENT_LENGTH);
    }
    if wants_later(&opened) {
      self.plugins.push(opened);
    }
    Ok(None)
  }

  async fn open_plugin(&mut self, name: &Name) -> Result<Option<OfPlugin>, Failure> {
    let Some(plugin) = self.snapshot.plugins.get(name) else {
      return Ok(None);
    };
    let caller = Asker {
      source: Source::Snapshot(Arc::clone(self.snapshot)),
      way: self.way,
    };
    match plugin.open(Arc::new(caller)).await {
      Ok(opened) => Ok(Some(opened)),
      Err(_) if plugin.config.pass_on_failure => Ok(None),
      Err(_) => Err(failed()),
    }
  }

  fn take_back(&mut self, message: Message, before: &str) -> Result<(), Failure> {
    self.parts.method = message.method;
    self.parts.headers = message.headers;
    self.body = message.body;
    if message.has_new_body {
      self.parts.headers.remove(header::CONTENT_LENGTH);
    }
    if let Some(chosen) = message.pool {
      let mut pools = self.snapshot.config.pools.iter();
      let pool = pools.find(|pool| pool.name == chosen);
      self.pool = pool.map(|pool| &pool.name).or(self.pool);
    }
    if message.path == before {
      return Ok(());
    }
    let (path, query) = match message.path.split_once('?') {
      Some((path, query)) => (path, Some(query.to_owned())),
      None => (message.path.as_str(), None),
    };
    let path = clean_path(path).map_err(|_| Failure::bad_request("the path is not valid"))?;
    let path = merge_slashes(&path);
    join(&path, query.as_deref())?;
    // If only the query is new, the path can still go on as the client wrote it.
    self.is_rewritten |= path != self.known.path;
    self.known.path = path;
    self.known.query = query.filter(|query| !query.is_empty());
    Ok(())
  }

  /// Lets the plugins see the answer: those that saw the request, the last one first, and then
  /// those of the rules about answers.
  pub async fn change_answer(&mut self, late: Vec<&Name>, mut reply: Reply) -> Reply {
    let mut plugins: Vec<OfPlugin> = std::mem::take(&mut self.plugins);
    plugins.reverse();
    let grpc = is_grpc(&self.known.headers);
    for name in late {
      match self.open_plugin(name).await {
        Ok(opened) => plugins.extend(opened),
        Err(failure) => return failure.into_reply(grpc),
      }
    }
    for plugin in plugins {
      reply = match self.change_with(&plugin, reply).await {
        Ok(reply) => reply,
        Err(failure) => return failure.into_reply(grpc),
      };
    }
    reply
  }

  async fn change_with(&mut self, plugin: &OfPlugin, mut reply: Reply) -> Result<Reply, Failure> {
    if plugin.wants(Step::Answer) {
      let (mut parts, body) = reply.response.into_parts();
      let message = Message {
        method: self.known.method.clone(),
        path: join(&self.known.path, self.known.query.as_deref())?.to_string(),
        status: Some(parts.status),
        headers: std::mem::take(&mut parts.headers),
        body,
        pool: None,
        has_new_body: false,
      };
      let facts = facts(plugin.plugin(), &self.known);
      let done = plugin.answer(message, facts).await;
      let message = done.message.ok_or_else(failed)?;
      if let Some(status) = message.status.filter(|status| *status != parts.status) {
        parts.status = status;
        reply.status = status;
      }
      parts.headers = message.headers;
      if message.has_new_body {
        parts.headers.remove(header::CONTENT_LENGTH);
      }
      reply.response = Response::from_parts(parts, message.body);
      match done.next {
        Ok(Next::GoOn) => {}
        Ok(Next::Leave) => return Ok(reply),
        Ok(Next::Answer(answer)) => return Ok(Reply::own(answer.map(full))),
        Err(_) if plugin.plugin().config.pass_on_failure => return Ok(reply),
        Err(_) => return Err(failed()),
      }
    }
    let status = reply.response.status().as_u16();
    let has_body = self.known.method != Method::HEAD && !matches!(status, 204 | 304);
    if plugin.wants(Step::AnswerBody) && has_body {
      let headers = reply.response.headers_mut();
      headers.remove(header::CONTENT_LENGTH);
      reply.response = reply.response.map(|body: Body| plugin.change_answer(body));
    }
    Ok(reply)
  }
}

/// Everybody who reads the messages of one WebSocket.
pub struct Readers {
  pub calls: Option<Announcer>,
  pub plugins: Vec<OfPlugin>,
}

impl Readers {
  pub fn are_there(&self) -> bool {
    self.calls.is_some() || want_messages(&self.plugins)
  }

  pub fn read_binary(&self) -> bool {
    let mut plugins = self.plugins.iter();
    plugins.any(|plugin| plugin.wants(Step::BinaryMessages))
  }

  /// `None`: the message doesn't go on.
  pub async fn change(
    &self,
    direction: Direction,
    kind: Kind,
    mut message: Vec<u8>,
  ) -> io::Result<Option<Vec<u8>>> {
    if kind == Kind::Text
      && let Some(calls) = &self.calls
      && let Ok(text) = std::str::from_utf8(&message)
      && let Some(new) = calls.change(direction, text)
    {
      message = new.into_bytes();
    }
    let from = match direction {
      Direction::ToBackend => From::Client,
      Direction::ToClient => From::Server,
    };
    let step = match kind {
      Kind::Text => Step::TextMessages,
      Kind::Binary => Step::BinaryMessages,
    };
    for number in 0..self.plugins.len() {
      // Who is nearest to one side hears it first.
      let place = match from {
        From::Client => number,
        From::Server => self.plugins.len() - 1 - number,
      };
      let plugin = self.plugins.get(place);
      let Some(plugin) = plugin.filter(|plugin| plugin.wants(step)) else {
        continue;
      };
      let change = plugin.message(from, kind == Kind::Text, &message).await;
      match change.map_err(io::Error::other)? {
        Change::Keep => {}
        Change::Replace(new) if new.is_empty() => return Ok(None),
        Change::Replace(new) => message = new,
      }
    }
    Ok(Some(message))
  }
}

/// The plugins of a TCP connection. `None` when one is missing that has to be there.
pub async fn open_for_stream(
  names: &[Name],
  talk: &Talk,
  snapshot: &Snapshot,
  gateway: &Arc<Gateway>,
  idle: Duration,
) -> Option<Vec<OfPlugin>> {
  let mut opened = Vec::new();
  let (client, local): (SocketAddr, SocketAddr) = (talk.between.client, talk.between.local);
  for plugin in names.iter().filter_map(|name| snapshot.plugins.get(name)) {
    let caller = Asker {
      source: Source::Gateway(Arc::clone(gateway)),
      way: Way {
        client,
        local,
        idle,
        one_try: None,
        only: None,
        websocket: false,
        trace: None,
      },
    };
    match plugin.open(Arc::new(caller)).await {
      Ok(one) if one.wants(Step::Bytes) => {
        one.know(facts(plugin, &Seen { talk, snapshot })).await;
        opened.push(one);
      }
      Ok(_) => {}
      Err(_) if plugin.config.pass_on_failure => {}
      Err(_) => return None,
    }
  }
  Some(opened)
}

/// Lets plugins change what one side of a TCP connection sent.
pub async fn change_bytes(
  plugins: &[OfPlugin],
  by_client: bool,
  mut bytes: Vec<u8>,
) -> io::Result<Vec<u8>> {
  let from = if by_client {
    From::Client
  } else {
    From::Server
  };
  for number in 0..plugins.len() {
    let place = if by_client {
      number
    } else {
      plugins.len() - 1 - number
    };
    if let Some(plugin) = plugins.get(place).filter(|_| !bytes.is_empty())
      && let Change::Replace(new) = plugin.bytes(from, &bytes).await.map_err(io::Error::other)?
    {
      bytes = new;
    }
  }
  Ok(bytes)
}

/// Carries the frames of a WebSocket, through everybody who reads them.
pub async fn carry_frames(
  client: impl AsyncRead + AsyncWrite,
  backend: impl AsyncRead + AsyncWrite,
  idle: Duration,
  stopping: watch::Receiver<bool>,
  readers: Readers,
) {
  if !readers.are_there() {
    let _ = limentin_http::carry_websocket(client, backend, idle, stopping).await;
    return;
  }
  let change = |direction, kind, message| readers.change(direction, kind, message);
  let binary = readers.read_binary();
  let carry = limentin_http::carry_messages(client, backend, idle, stopping, binary, change);
  let _ = Box::pin(carry).await;
}
