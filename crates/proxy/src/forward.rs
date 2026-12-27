use std::any::Any;
use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use bytes::Bytes;
use http::request::Parts;
use http::uri::PathAndQuery;
use http::{
  HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version, header,
};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use limentin_base::Name;
use limentin_calls::Door;
use limentin_client::{TlsFacts, resolve};
use limentin_config::{Route, VirtualServer};
use limentin_http::{
  Asked, Body, Buffer, Forwarded, accept_websocket, ask_for_websocket, asks_for_websocket, buffer,
  end_grpc_at, full, grpc_timeout, hold, is_grpc, join_cookies, limit_idle,
  remove_connection_headers, set_forwarded_headers, slow_down, take_out, tunnel,
};
use limentin_quic::Offer;
use limentin_upstream::Taken;
use tokio::sync::{oneshot, watch};
use tokio::time::timeout_at;

use crate::calls::{self, Announcer};
use crate::content::fit_to_client;
use crate::exchange::{Exchange, FromBackend, Way};
use crate::facts::{Answered, End, Known};
use crate::jump::MOST_JUMPS;
use crate::listen::Held;
use crate::models::{Choosing, by_order};
use crate::plugins::{Readers, carry_frames, want_messages};
use crate::record::{CAPTURED_BODY, tell_the_end};
use crate::reply::{Failure, From, Reply, without_body};
use crate::scripts::prepare as prepare_for_scripts;
use crate::serve::Served;
use crate::session::open_session;
use crate::snapshot::Snapshot;
use crate::visit::{Next, Visit, address_of_client, join};
use limentin_limits::caps;

const CLIENT_CERT: HeaderName = HeaderName::from_static("client-cert");
const CLIENT_CERT_CHAIN: HeaderName = HeaderName::from_static("client-cert-chain");

/// The two ends of a client connection.
pub struct Ends {
  /// The address in the config, which finds the virtual servers.
  pub listen: SocketAddr,
  /// What the client connected to.
  pub local: SocketAddr,
  /// The other end, or whom it speaks for by the PROXY protocol.
  pub client: SocketAddr,
  /// The private connection of a cloud through which it came.
  pub private_link: Option<String>,
  pub tls: Option<TlsFacts>,
  /// Tells the client that it can use HTTP/3.
  pub alt_svc: Option<HeaderValue>,
  /// Turns true when the address lets in other clients than before.
  pub outdated: Option<watch::Receiver<bool>>,
  pub held: Arc<Held>,
}

/// Something that lasts as long as its request.
pub type Guard = Arc<dyn Any + Send + Sync>;

pub async fn answer(
  snapshot: Arc<Snapshot>,
  ends: Arc<Ends>,
  mut request: Request<Body>,
  guard: Guard,
) -> Response<Body> {
  let grpc = is_grpc(request.headers());
  let upgrade = hyper::upgrade::on(&mut request);
  let (mut parts, mut body) = request.into_parts();
  let websocket = asks_for_websocket(&mut parts).map(|asked| {
    let client = if parts.version == Version::HTTP_3 {
      ClientOfWebSocket::Bodies(std::mem::replace(&mut body, full("")))
    } else {
      ClientOfWebSocket::Upgrade(upgrade)
    };
    (asked, client)
  });
  let session = parts.extensions.remove::<Offer>();
  let trusted = &snapshot.config.trusted_proxies;
  let client = resolve(ends.client.ip(), &parts.headers, trusted);
  let mut known = Known::new(Arc::clone(&snapshot), ends, &parts, &client);
  let (reply, mut known) = match find_server(&snapshot, &mut known, &parts, session.is_some()) {
    Err(failure) => (failure.into_reply(grpc), known),
    Ok((server, sent_path)) => {
      prepare(&mut parts, &client, &known);
      let trip = Trip {
        server,
        route: None,
        sent_path,
        websocket,
        session,
        door: None,
        deadline: None,
        grpc,
      };
      trip.go(&snapshot, known, parts, body, guard).await
    }
  };
  let status = reply.response.status();
  known.answer = Some(Answered {
    status,
    // Most logs don't ask for them.
    headers: if snapshot.observer.logs.is_empty() && snapshot.observer.captures.is_empty() {
      HeaderMap::new()
    } else {
      reply.response.headers().clone()
    },
    server: reply.from.as_ref().and_then(|from| from.server.clone()),
  });
  let has_no_body = known.method == Method::HEAD || matches!(status.as_u16(), 204 | 304);
  let response = if reply.from.is_none() && !reply.switched && has_no_body {
    without_body(reply.response)
  } else {
    reply.response
  };
  if let Some(until) = reply.lives {
    // The end of a WebSocket or a session is the end of its request.
    tokio::spawn(async move {
      if let Ok(over) = until.await {
        known.end = Some(End {
          bytes: over.numbers.bytes_to_client.load(Ordering::Relaxed),
          finished: over.end.is_clean(),
          body_start: Bytes::new(),
        });
        known.session = Some(over);
      }
      drop(known);
    });
    return response;
  }
  response.map(|body| tell_the_end(body, known))
}

/// The virtual server for a request, and its path as the backend gets it if no rule changes it.
fn find_server<'a>(
  snapshot: &'a Snapshot,
  known: &mut Known,
  parts: &Parts,
  opens_session: bool,
) -> Result<(&'a VirtualServer, String), Failure> {
  let target = if opens_session {
    limentin_request::read_opening(parts)
  } else {
    limentin_request::read(parts)
  };
  let target = target.map_err(|refusal| Failure::bad_request(refusal.to_string()))?;
  known.host.clone_from(&target.host);
  known.path.clone_from(&target.path);
  known.sent_path = target.path;
  let tls = known.ends.tls.as_ref();
  if tls.is_some_and(|tls| !belongs_here(tls, &target.host)) {
    let text = "this connection is for another host";
    return Err(Failure::new(StatusCode::MISDIRECTED_REQUEST, text));
  }
  let servers = &snapshot.config.virtual_servers;
  let server = limentin_rules::select_virtual_server(servers, known.ends.listen, &target.host)
    .ok_or_else(nothing)?;
  known.virtual_server = Some(server.name.clone());
  if let Some(name) = &server.visitor_cookie {
    let sent = known.cookie(name).map(Cow::into_owned);
    let is_ours = |id: &String| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit());
    known.visitor = sent.filter(is_ours);
  }
  Ok((server, target.sent_path))
}

/// A browser may use one connection for several hosts, but only those that the certificate names.
/// Everything else is a request that was meant for somebody else.
fn belongs_here(tls: &TlsFacts, host: &str) -> bool {
  let Some(asked) = &tls.host else {
    return true;
  };
  asked == host
    || tls
      .certificates
      .iter()
      .any(|certificate| certificate.covers(host))
}

fn nothing() -> Failure {
  Failure::new(StatusCode::NOT_FOUND, "nothing is served here")
}

/// The way of a request through one virtual server.
struct Trip<'a> {
  server: &'a VirtualServer,
  route: Option<&'a Route>,
  sent_path: String,
  websocket: Option<(Asked, ClientOfWebSocket)>,
  session: Option<Offer>,
  /// Where the calls go that clients and servers agree on here.
  door: Option<Arc<Door>>,
  /// Until when a gRPC client waits.
  deadline: Option<tokio::time::Instant>,
  grpc: bool,
}

impl<'a> Trip<'a> {
  /// Whatever goes wrong from here on, the rules of the virtual server see it.
  async fn go(
    mut self,
    snapshot: &'a Arc<Snapshot>,
    mut known: Known,
    mut parts: Parts,
    mut body: Body,
    guard: Guard,
  ) -> (Reply, Known) {
    let (server, grpc) = (self.server, self.grpc);
    if self.websocket.is_some() {
      // What follows belongs to the WebSocket.
      ask_for_websocket(&mut parts.headers);
      body = full("");
    }
    let is_new = server.visitor_cookie.is_some() && known.visitor.is_none();
    if is_new {
      known.visitor = Some(format!("{:032x}", fastrand::u128(..)));
    }
    let traces = snapshot.config.traces.as_ref();
    let way = Way {
      client: address_of_client(known.client, known.ends.client),
      local: known.ends.local,
      idle: snapshot.config.limits.idle_timeout,
      only: None,
      one_try: None,
      websocket: self.websocket.is_some() || self.session.is_some(),
      trace: traces.map(|_| known.trace().0),
    };
    let mut visit = Visit::new(snapshot, known, parts, body, way);
    visit.guards.push(guard);
    if grpc {
      let timeout = grpc_timeout(&visit.parts.headers);
      self.deadline = timeout.and_then(|timeout| tokio::time::Instant::now().checked_add(timeout));
    }
    let reply = match self.run(&mut visit).await {
      Ok(reply) if visit.checked.is_some() => Box::pin(visit.filter_answer(reply)).await,
      other => other,
    };
    let reply = match reply {
      Ok(reply) => reply,
      Err(failure) => visit.blame(failure).into_reply(grpc),
    };
    let route = self.route;
    let lists = [
      server.rules.as_slice(),
      route.map_or(&[][..], |route| &route.rules),
    ];
    let prefix = route
      .filter(|route| route.strip_prefix && !visit.is_rewritten)
      .map_or("", |route| route.prefix());
    let mut reply = visit.finish(lists, prefix, reply).await;
    if is_new && let Some(cookie) = visitor_cookie(server, &visit.known) {
      reply
        .response
        .headers_mut()
        .append(header::SET_COOKIE, cookie);
    }
    if reply.switched {
      return (reply, visit.known);
    }
    if let Some(compression) = &server.compression
      && !grpc
      && route.is_none_or(|route| route.compression)
    {
      reply = fit_to_client(&visit.known, compression, reply)
        .unwrap_or_else(|failure| failure.into_reply(grpc));
    }
    // The request counts until its answer is through.
    let (guards, speeds) = (visit.guards, visit.speeds);
    reply.response = reply.response.map(|mut body| {
      for speed in speeds {
        body = slow_down(body, move |bytes| speed.sent(bytes, Instant::now()));
      }
      hold(body, guards)
    });
    (reply, visit.known)
  }

  async fn run(&mut self, visit: &mut Visit<'a>) -> Result<Reply, Failure> {
    let snapshot = visit.snapshot;
    let inside = snapshot
      .counters(&self.server.name)
      .ok_or_else(nothing)?
      .enter(
        self.server.concurrent_requests,
        self.server.requests_per_second,
        Instant::now(),
      )
      .map_err(|full| match full {
        caps::Full::TooMany => Failure::new(
          StatusCode::SERVICE_UNAVAILABLE,
          "too many requests at the same time",
        ),
        caps::Full::TooFast => Failure::new(StatusCode::TOO_MANY_REQUESTS, "too many requests"),
      })?;
    visit.guards.push(Arc::new(inside));
    if let Some(page) = Box::pin(visit.sign_in_page(self.server)).await {
      return page;
    }
    let has_rules = match visit.run(&self.server.rules).await? {
      Next::Answer(reply) => return Ok(reply),
      Next::MoreRules | Next::Jump => true,
      Next::Backend => false,
    };
    let start = visit.start();
    let mut was_rewritten = false;
    for _ in 0..=MOST_JUMPS {
      let path = &visit.known.path;
      let name = visit.goes_to.take();
      let route = limentin_rules::find_route(self.server, name, path).ok_or_else(nothing)?;
      was_rewritten |= std::mem::take(&mut visit.is_rewritten);
      self.route = Some(route);
      visit.known.route = Some(route.path.clone());
      if route.internal && name.is_none() && !was_rewritten {
        return Err(nothing());
      }
      let reply = self.take(visit, route, has_rules, was_rewritten).await;
      let lists = [self.server.rules.as_slice(), &route.rules];
      let reply = reply.transpose();
      if let Some(reply) = reply.and_then(|reply| visit.stays(lists, reply, self.grpc)) {
        return reply;
      }
      visit.start_over(&start);
    }
    let text = "the routes send this request around in a circle";
    Err(Failure::new(StatusCode::INTERNAL_SERVER_ERROR, text))
  }

  /// What one route does with the request. `None` if it goes on to another one.
  async fn take(
    &mut self,
    visit: &mut Visit<'a>,
    route: &'a Route,
    has_rules: bool,
    was_rewritten: bool,
  ) -> Result<Option<Reply>, Failure> {
    let snapshot = visit.snapshot;
    if let Some(idle) = route.idle {
      visit.way.idle = idle;
    }
    if let Some(most) = route.max_request {
      visit.limit_body(most)?;
    }
    if has_rules {
      match visit.run(&route.rules).await? {
        Next::Answer(reply) => return Ok(Some(reply)),
        Next::Jump => return Ok(None),
        Next::MoreRules | Next::Backend => {}
      }
    }
    let query = visit.known.query.as_deref();
    let path = if visit.is_rewritten {
      // The rules of a route have the last word on its path.
      join(&visit.known.path, query)?
    } else if was_rewritten || route.strip_prefix {
      limentin_rules::path_for_backend(route, &visit.known.path, query)
        .ok_or_else(|| Failure::bad_request("the path is not valid"))?
    } else {
      join(&self.sent_path, query)?
    };
    if visit.filter.is_some() {
      Box::pin(visit.filter_request(self.grpc)).await?;
    }
    let is_stripped = route.strip_prefix && !visit.is_rewritten && !was_rewritten;
    if let Some(files) = route.files.as_ref().filter(|_| visit.pool.is_none()) {
      let has_pool = route.pool.is_some();
      match Box::pin(visit.serve(files, &path, has_pool, is_stripped)).await? {
        Served::Reply(reply) => return Ok(Some(reply)),
        Served::Elsewhere => return Ok(None),
        Served::ByPool => {}
      }
    }
    if let Some(name) = &route.mqtt
      && (self.websocket.is_some() || route.pool.is_none())
    {
      return crate::devices::open(visit, name, self.websocket.take()).map(Some);
    }
    if route.admin && visit.pool.is_none() {
      return Box::pin(crate::api::ask(visit, &path)).await.map(Some);
    }
    if let Some(name) = &route.ai
      && visit.pool.is_none()
    {
      return Box::pin(crate::models::ask(visit, name, &path))
        .await
        .map(Some);
    }
    if let Some(name) = &route.mcp
      && visit.pool.is_none()
    {
      return Box::pin(crate::models::call(visit, name, &path))
        .await
        .map(Some);
    }
    if let Some(name) = route.dns.as_ref().filter(|_| visit.pool.is_none()) {
      return Box::pin(crate::dns::ask(visit, name, &path))
        .await
        .map(Some);
    }
    let pool = visit.pool.or(route.pool.as_ref()).ok_or_else(nothing)?;
    if let Some(name) = &route.webrtc {
      self.door = Some(snapshot.doors.get(name).ok_or_else(nothing)?);
      // The gateway has to read the messages.
      visit.parts.headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
    }
    if visit.way.websocket && want_messages(&visit.plugins) {
      visit.parts.headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
    }
    visit.wait_for(route.buffer.request).await?;
    if let Some(scripts) = snapshot.backend(pool).and_then(|one| one.scripts.as_ref()) {
      Box::pin(prepare_for_scripts(visit, scripts)).await?;
    }
    visit.send_copies(&path).await?;
    if !snapshot.observer.captures.is_empty() {
      if !visit.way.websocket {
        visit.known.body_start = visit.read_ahead(CAPTURED_BODY).await?;
      }
      visit.known.to_backend = Some((path.to_string(), visit.parts.headers.clone()));
    }
    let start = Instant::now();
    let reply = if let Some(offer) = self.session.take() {
      let options = route.webtransport.as_ref().ok_or_else(|| {
        let text = "this route takes no WebTransport sessions";
        Failure::new(StatusCode::NOT_FOUND, text)
      })?;
      let unavailable = &self.server.unavailable;
      let nobody = Failure::new(unavailable.status, unavailable.text.clone());
      visit.show_credentials().await?;
      Box::pin(open_session(visit, pool, &path, &offer, options, nobody)).await
    } else if let Some(door) = self.door.clone().filter(|_| self.websocket.is_none()) {
      let unavailable = &self.server.unavailable;
      let nobody = Failure::new(unavailable.status, unavailable.text.clone());
      visit.show_credentials().await?;
      Box::pin(calls::send(visit, pool, &path, door, nobody)).await
    } else if visit.caching.is_some()
      && !self.grpc
      && self.websocket.is_none()
      && (snapshot.pools.get(pool)).is_none_or(|pool| pool.picker().is_none())
    {
      Box::pin(self.send_cached(visit, pool, &path)).await
    } else {
      self.send(visit, pool, &path).await
    };
    visit.known.server_time = Some(start.elapsed());
    reply.map(Some)
  }

  async fn send_cached(
    &mut self,
    visit: &mut Visit<'a>,
    pool: &Name,
    path: &PathAndQuery,
  ) -> Result<Reply, Failure> {
    let Some(plan) = visit.plan() else {
      return self.send(visit, pool, path).await;
    };
    let unavailable = &self.server.unavailable;
    let nobody = Failure::new(unavailable.status, unavailable.text.clone());
    if let Some(reply) = visit.ask_cache(&plan, pool, path, nobody).await? {
      return Ok(reply);
    }
    let mut reply = self.send(visit, pool, path).await?;
    visit.passed(&plan, &mut reply);
    Ok(reply)
  }

  async fn send(
    &mut self,
    visit: &mut Visit<'a>,
    pool: &Name,
    path: &PathAndQuery,
  ) -> Result<Reply, Failure> {
    let snapshot = visit.snapshot;
    if visit.credentials.is_some() {
      Box::pin(visit.show_credentials()).await?;
    }
    let choosing = Box::pin(crate::models::choose(visit, pool, path)).await?;
    let picked = match choosing {
      Choosing::Free => None,
      Choosing::Picked(servers, talk) => Some((servers, talk)),
      Choosing::Answered(reply) => return Ok(reply),
    };
    let (picked, talk) = picked.unzip();
    let score = picked.map(|picked| move |server, _| by_order(&picked, server));
    let body = std::mem::replace(&mut visit.body, full(""));
    let exchange = Exchange::new(snapshot, pool, &visit.parts, path, body, visit.way);
    let mut exchange = exchange.ok_or_else(nothing)?;
    exchange.choice.scores = score.as_ref().map(|score| score as _);
    let unavailable = &self.server.unavailable;
    let run = exchange.run(Failure::new(unavailable.status, unavailable.text.clone()));
    let end = self.deadline.into_iter().chain(visit.answer_until).min();
    let (response, taken) = match end {
      None => run.await?,
      Some(end) => timeout_at(end, run).await.map_err(|_| {
        let text = "the answer took longer than it may";
        Failure::new(StatusCode::GATEWAY_TIMEOUT, text)
      })??,
    };
    if response.status() == StatusCode::SWITCHING_PROTOCOLS
      && let Some((asked, client)) = self.websocket.take()
    {
      let taken = Arc::new(taken);
      let door = self.door.take();
      let calls = door.and_then(|door| Announcer::new(visit, pool, door, Arc::clone(&taken)));
      return open_websocket(visit, asked, client, response, taken, calls);
    }
    let from = From::of(&taken);
    let set_cookie = taken.set_cookie.clone();
    if let Some(pool) = snapshot.pools.get(pool) {
      pool.learn(&taken, response.headers());
    }
    let kept = self.route.map(|route| route.buffer).unwrap_or_default();
    let buffered = Buffer {
      memory: kept.answer,
      disk: kept.answer_on_disk,
      folder: snapshot.config.limits.buffer_folder.clone(),
    };
    let (idle, deadline) = (visit.way.idle, self.deadline);
    let server = taken.server().address;
    let response = response.map(|body| {
      let body = hold(limit_idle(body, idle), taken);
      match deadline {
        Some(end) => end_grpc_at(body, end),
        None if kept.answer > 0 => buffer(body, buffered),
        None => body,
      }
    });
    let response = match talk.zip(server.ip()) {
      None => response,
      Some((talk, server)) => talk.tell(response, server),
    };
    let mut reply = Reply::from_backend(response, from);
    if let Some(cookie) = set_cookie {
      reply
        .response
        .headers_mut()
        .append(header::SET_COOKIE, cookie);
    }
    Ok(reply)
  }
}

/// Where the frames of a client come from and go to.
pub enum ClientOfWebSocket {
  /// The rest of its connection or of its HTTP/2 stream.
  Upgrade(OnUpgrade),
  /// The body of its HTTP/3 request, and the one of the answer.
  Bodies(Body),
}

fn open_websocket(
  visit: &mut Visit<'_>,
  asked: Asked,
  client: ClientOfWebSocket,
  mut response: FromBackend,
  taken: Arc<Taken>,
  calls: Option<Announcer>,
) -> Result<Reply, Failure> {
  let backend = hyper::upgrade::on(&mut response);
  let mut response = response.map(|_| full(""));
  let Some(status) = accept_websocket(asked, response.headers_mut()) else {
    let text = "the backend switched to something else";
    return Err(Failure::new(StatusCode::BAD_GATEWAY, text));
  };
  *response.status_mut() = status;
  response.extensions_mut().clear();
  let mut bodies = None;
  let mut upgrade = None;
  match client {
    ClientOfWebSocket::Upgrade(client) => upgrade = Some(client),
    ClientOfWebSocket::Bodies(body) => {
      let (client, body) = tunnel(body);
      *response.body_mut() = body;
      bodies = Some(client);
    }
  }
  let readers = Readers {
    calls,
    plugins: std::mem::take(&mut visit.plugins),
  };
  let ends = &visit.known.ends;
  let (lives, until) = oneshot::channel();
  let held = (
    lives,
    Arc::clone(&ends.held),
    taken,
    std::mem::take(&mut visit.guards),
  );
  let (idle, have_to_leave) = (visit.way.idle, ends.have_to_leave());
  tokio::spawn(async move {
    let (stop, stopping) = watch::channel(false);
    let leave = async {
      have_to_leave.await;
      let _ = stop.send(true);
      std::future::pending::<()>().await;
    };
    let carry = async {
      let Ok(backend) = backend.await.map(TokioIo::new) else {
        return;
      };
      if let Some(client) = bodies {
        carry_frames(client, backend, idle, stopping, readers).await;
      } else if let Some(upgrade) = upgrade
        && let Ok(client) = upgrade.await
      {
        carry_frames(TokioIo::new(client), backend, idle, stopping, readers).await;
      }
    };
    tokio::select! {
      () = carry => {}
      () = leave => {}
    }
    drop(held);
  });
  Ok(Reply {
    switched: true,
    lives: Some(until),
    ..Reply::own(response)
  })
}

fn visitor_cookie(server: &VirtualServer, known: &Known) -> Option<HeaderValue> {
  let (name, id) = (server.visitor_cookie.as_ref()?, known.visitor.as_ref()?);
  let secure = if known.scheme == "https" {
    "; Secure"
  } else {
    ""
  };
  let year = 365 * 24 * 60 * 60;
  let cookie = format!("{name}={id}; Path=/; Max-Age={year}; HttpOnly; SameSite=Lax{secure}");
  HeaderValue::from_str(&cookie).ok()
}

/// Turns the head of a request into what the backend gets.
fn prepare(parts: &mut Parts, client: &limentin_client::Client, known: &Known) {
  let (host, tls) = (known.host.as_str(), known.ends.tls.as_ref());
  join_cookies(&mut parts.headers);
  // HTTP/2 names the host, with its port, in the address of the request.
  let named = parts.uri.authority().map_or(host, |named| named.as_str());
  if !parts.headers.contains_key(header::HOST)
    && let Ok(host) = HeaderValue::from_str(named)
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
    scheme: if tls.is_some() { "https" } else { "http" },
    trusted: client.trusted,
  };
  set_forwarded_headers(&mut parts.headers, &forwarded);
  if !client.trusted {
    take_out(&mut parts.headers, &CLIENT_CERT);
    take_out(&mut parts.headers, &CLIENT_CERT_CHAIN);
  }
  if let Some(certificate) = tls.and_then(|tls| tls.client.clone()) {
    parts.headers.insert(CLIENT_CERT, certificate);
  }
  parts.version = Version::HTTP_11;
  // Tells hyper that this isn't a request it received, but one to write from scratch.
  parts.extensions.clear();
}
