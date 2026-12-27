//! One request on its way through the lane.

use std::borrow::Cow;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use limentin_base::Name;
use limentin_client::resolve;
use limentin_config::{Coding, Config, Route, VirtualServer};
use limentin_files::{Look, Page};
use limentin_http::{Exchange, Fitting, is_grpc, pack_all};
use limentin_limits::caps;
use limentin_request::{clean_path, merge_slashes, read_host};
use limentin_rules::{path_for_backend, select_route, select_virtual_server};
use limentin_workers::Buffer;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::answer::{Framing, Head, take_out};
use crate::ask::{Failure, Question, finish};
use crate::facts::{Known, Sent, find};
use crate::head::{MOST_HEADERS, Read, Request, read_request, room, take_apart};
use crate::io::Clock;
use crate::relay::Limits;
use crate::rules::{Next, Own, Visit, join};
use crate::way::{Alone, Among, Way};
use crate::{BODY_TIMEOUT, Between, Client, House, Rooms};
use limentin_message::ToClient;

/// The longest request, with its head and its body. We have all of it before a server hears of it,
/// so it can go to another one if the first one fails.
const LONGEST: usize = 32 * 1024;

/// Files up to this length are packed as a whole, and the copy stays in memory.
pub const LONGEST_PACKED: u64 = 4 * 1024 * 1024;

/// Where an authority for certificates looks for its proof.
const CHALLENGES: &str = "/.well-known/acme-challenge/";

const FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const CLIENT_CERT: HeaderName = HeaderName::from_static("client-cert");
const CLIENT_CERT_CHAIN: HeaderName = HeaderName::from_static("client-cert-chain");

/// What the connection does next.
pub enum Step {
  /// The head isn't all there.
  Head,
  /// The body isn't. The whole request has this many bytes.
  Body(usize),
  /// Nothing has happened to the request, and somebody else has to take it.
  Unusual,
  /// The request had this many bytes. Another one may follow.
  Next(usize),
  Close,
  /// The client is gone, or its answer broke off.
  Broken,
}

/// Lowercase, without the port. Most hosts can stay where they are.
fn host_of<'a>(host: &'a str) -> Option<Cow<'a, str>> {
  let is_plain =
    |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'.';
  let (name, port) = host.split_once(':').unwrap_or((host, ""));
  let is_good = !name.is_empty()
    && !name.ends_with('.')
    && name.bytes().all(is_plain)
    && port.bytes().all(|byte| byte.is_ascii_digit())
    && (port.is_empty() || port.parse::<u16>().is_ok());
  if is_good {
    return Some(Cow::Borrowed(name));
  }
  read_host(host).ok().map(Cow::Owned)
}

/// The path for the rules, and the one for the server. Most paths are clean already.
fn paths_of<'a>(path: &'a str) -> Option<(Cow<'a, str>, Cow<'a, str>)> {
  if !path.contains(['%', '\\']) && !path.contains("//") && !path.contains("/.") {
    return Some((Cow::Borrowed(path), Cow::Borrowed(path)));
  }
  let sent = clean_path(path).ok()?;
  Some((Cow::Owned(merge_slashes(&sent)), Cow::Owned(sent)))
}

/// Answers the request at the start of `bytes`.
pub async fn pass<S>(
  way: Alone<'_, S>,
  clock: &mut Clock,
  bytes: &[u8],
  house: &dyn House,
  between: &Between<'_>,
) -> Step
where
  S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
  let mut headers = room();
  let request = match read_request(bytes, &mut headers) {
    Read::More => return Step::Head,
    Read::Unusual => return Step::Unusual,
    Read::Whole(request) => request,
  };
  let rooms = house.rooms();
  let Some(mut ready) = prepare(&request, &*rooms.0, between) else {
    return Step::Unusual;
  };
  let length = usize::try_from(request.length).ok();
  let length = length.filter(|length| *length <= LONGEST && request.size + length <= LONGEST);
  let Some(length) = length else {
    return Step::Unusual;
  };
  let size = request.size + length;
  let Some(body) = bytes.get(request.size..size) else {
    return Step::Body(size);
  };
  if !ready.find_file(&request).await {
    return Step::Unusual;
  }
  let mut client = Client { way, clock };
  client.way.is_watched = bytes.len() == size;
  client.way.is_last |= request.is_last;
  let done = answer(&mut client, &request, ready, body).await;
  match done {
    Done::Good if client.way.is_last => Step::Close,
    Done::Good => Step::Next(size),
    Done::Broken => Step::Broken,
  }
}

/// Answers one request of HTTP/2 or HTTP/3. If it isn't an ordinary one, it comes back, and nothing has
/// happened to it.
pub async fn pass_one<T: ToClient>(
  head: limentin_message::Head,
  mut stream: T,
  house: &dyn House,
  between: &Between<'_>,
) -> Option<(limentin_message::Head, T)> {
  {
    // Only as many as there are, because the future of a request is moved around.
    let count = MOST_HEADERS.min(1 + head.fields.len());
    let mut headers = vec![httparse::EMPTY_HEADER; count];
    let request = take_apart(&head, &mut headers);
    let rooms = house.rooms();
    let ready = request.as_ref();
    let ready = ready.and_then(|request| prepare(request, &*rooms.0, between));
    let mut clock = Clock::default();
    if let (Some(request), Some(mut ready)) = (&request, ready)
      && request.length <= LONGEST as u64
      && ready.find_file(request).await
    {
      let whole = clock.within(BODY_TIMEOUT, |cx| stream.poll_whole(cx, LONGEST));
      if let Some(Some(body)) = whole.await {
        let way = Among {
          stream,
          is_over: false,
        };
        let mut client = Client {
          way,
          clock: &mut clock,
        };
        answer(&mut client, request, ready, &body).await;
        return None;
      }
    }
  }
  Some((head, stream))
}

/// An ordinary request, and what we found out about it.
struct Ready<'a> {
  rooms: &'a dyn Rooms,
  between: &'a Between<'a>,
  host: Cow<'a, str>,
  path: Cow<'a, str>,
  sent_path: Cow<'a, str>,
  server: &'a VirtualServer,
  /// The one for the path as it came.
  route: Option<&'a Route>,
  /// What its folder has at the path.
  page: Option<Arc<Page>>,
}

impl Ready<'_> {
  /// Looks for the file if the route has a folder. `false`: the request isn't for the lane.
  async fn find_file(&mut self, request: &Request<'_, '_>) -> bool {
    let Some((route, files)) = self
      .route
      .and_then(|route| Some((route, route.files.as_ref()?)))
    else {
      return true;
    };
    if !matches!(request.method, Method::GET | Method::HEAD) {
      return route.pool.is_some();
    }
    let below = if route.strip_prefix {
      let below = path_for_backend(route, &self.path, None);
      let Some(below) = below else {
        return false;
      };
      // The prefix alone is the folder without its slash.
      let is_prefix = below.path() == "/" && !self.sent_path.ends_with('/');
      Cow::Owned(if is_prefix { "" } else { below.path() }.to_owned())
    } else {
      Cow::Borrowed(&*self.sent_path)
    };
    let Some(folder) = self.rooms.folder(&files.folder) else {
      return false;
    };
    let look = match folder.remember(files, &below) {
      Some(look) => Some(look),
      None => folder.look(files, &below).await,
    };
    let compression = self.server.compression.as_ref();
    let compression = compression.filter(|_| route.compression);
    let is_too_long = |page: &Page| {
      page.plain.length() > LONGEST_PACKED
        && compression.is_some_and(|compression| page.is_to_be_packed(compression))
    };
    match look {
      // It has to be packed on its way, because it is too long to keep a packed copy.
      Some(Look::File(page)) if is_too_long(&page) => return false,
      Some(Look::File(page)) => self.page = Some(page),
      // The pool answers, or nobody does.
      Some(Look::Nothing) => return files.otherwise.is_none(),
      None => return false,
    }
    true
  }
}

/// `None`: the request isn't for the lane.
fn prepare<'a>(
  request: &'a Request<'a, 'a>,
  rooms: &'a dyn Rooms,
  between: &'a Between<'a>,
) -> Option<Ready<'a>> {
  let config = rooms.config();
  if rooms.is_closed(between.listen) || request.path.starts_with(CHALLENGES) {
    return None;
  }
  let host = host_of(request.host)?;
  let (path, sent_path) = paths_of(request.path)?;
  if between.tls.is_some_and(|tls| !tls.is_for(&host)) {
    return None;
  }
  let server = select_virtual_server(&config.virtual_servers, between.listen, &host)?;
  let route = select_route(server, &path);
  rooms.plan().takes(config, server, route).then_some(Ready {
    rooms,
    between,
    host,
    path,
    sent_path,
    server,
    route,
    page: None,
  })
}

async fn answer<'a, W: Way>(
  client: &mut Client<'_, W>,
  request: &'a Request<'a, 'a>,
  ready: Ready<'a>,
  body: &'a [u8],
) -> Done {
  let Ready {
    rooms,
    between,
    server,
    route,
    ref page,
    ..
  } = ready;
  let page = page.clone();
  let mut visit = Visit::new(Known {
    rooms,
    between,
    started: Instant::now(),
    version: W::VERSION,
    request,
    headers: request.headers,
    host: ready.host,
    path: ready.path,
    query: request.query.map(Cow::Borrowed),
    sent_path: ready.sent_path,
    virtual_server: &server.name,
    route: None,
    client: between.client.ip(),
    trusted: false,
    scheme: if between.tls.is_some() {
      "https"
    } else {
      "http"
    },
    status: None,
    answer_headers: None,
    server: None,
    refusal: None,
    server_time: None,
    bytes: None,
    finished: false,
    request_id: OnceLock::new(),
    random: OnceLock::new(),
  });
  introduce(&mut visit, rooms.config(), request);
  if !request.has_length && !body.is_empty() {
    let length = Cow::Owned(body.len().to_string());
    visit.own.push((header::CONTENT_LENGTH, length));
  }
  let mut trip = Trip {
    rooms,
    server,
    route: None,
    page,
    body,
    inside: None,
  };
  trip.go(&mut visit, client, route).await
}

/// Tells the server who the client is. What a stranger says about itself is thrown away.
fn introduce<'a>(visit: &mut Visit<'a>, config: &Config, request: &'a Request<'a, 'a>) {
  let known = &mut visit.known;
  visit.left = request.left;
  let mut chain = None;
  if !config.trusted_proxies.is_empty() {
    let mut said = HeaderMap::new();
    for sent in known.headers {
      if sent.name.eq_ignore_ascii_case(FORWARDED_FOR.as_str())
        && let Ok(value) = HeaderValue::from_bytes(sent.value)
      {
        said.append(FORWARDED_FOR, value);
      }
    }
    let client = resolve(known.between.client.ip(), &said, &config.trusted_proxies);
    known.client = client.address;
    known.trusted = client.trusted;
    if client.trusted {
      known.scheme = match find(known.headers, FORWARDED_PROTO.as_str()) {
        Some(b"https") => "https",
        Some(b"http") => "http",
        _ => known.scheme,
      };
      let all = std::iter::once(client.address).chain(client.through);
      let all: Vec<String> = all.map(|one| one.to_canonical().to_string()).collect();
      chain = Some(all.join(", "));
    }
  }
  let own_scheme = if known.between.tls.is_some() {
    "https"
  } else {
    "http"
  };
  let chain = chain.map_or(Cow::Borrowed(&*known.between.client_text), Cow::Owned);
  let ours = [
    (FORWARDED_FOR, chain, false),
    (FORWARDED_PROTO, Cow::Borrowed(own_scheme), known.trusted),
    (FORWARDED_HOST, Cow::Borrowed(request.host), known.trusted),
  ];
  visit.own.reserve(4);
  for (name, value, may_stay) in ours {
    let is_it = |other: &&httparse::Header| other.name.eq_ignore_ascii_case(name.as_str());
    if may_stay && known.headers.iter().filter(is_it).count() == 1 {
      continue;
    }
    if request.has_claims {
      take_out(known.headers, &mut visit.left, &name);
    }
    visit.own.push((name, value));
  }
  if request.has_claims && !known.trusted {
    take_out(known.headers, &mut visit.left, &CLIENT_CERT);
    take_out(known.headers, &mut visit.left, &CLIENT_CERT_CHAIN);
  }
  let certificate = known.between.tls.and_then(|tls| tls.client.as_ref());
  if let Some(certificate) = certificate.and_then(|one| one.to_str().ok()) {
    take_out(known.headers, &mut visit.left, &CLIENT_CERT);
    visit.own.push((CLIENT_CERT, Cow::Borrowed(certificate)));
  }
}

pub enum Done {
  /// The client has its answer.
  Good,
  Broken,
}

pub struct Trip<'a> {
  pub rooms: &'a dyn Rooms,
  pub server: &'a VirtualServer,
  pub route: Option<&'a Route>,
  page: Option<Arc<Page>>,
  body: &'a [u8],
  /// The request counts until its answer is through.
  inside: Option<caps::Inside>,
}

/// Where a request goes.
enum Goal<'a> {
  Page(Arc<Page>),
  Server(Place<'a>),
}

struct Place<'a> {
  pool: &'a Name,
  path: Cow<'a, str>,
  idle: Duration,
}

fn nothing() -> Own {
  Own::failure(StatusCode::NOT_FOUND, "nothing is served here")
}

impl<'a> Trip<'a> {
  async fn go<W: Way>(
    &mut self,
    visit: &mut Visit<'a>,
    client: &mut Client<'_, W>,
    route: Option<&'a Route>,
  ) -> Done {
    let goal = match self.choose(visit, route) {
      Ok(Goal::Server(goal)) => goal,
      Ok(Goal::Page(page)) => return self.send_page(visit, client, &page).await,
      Err(own) => return self.answer(visit, client, own).await,
    };
    let (Some(route), Some((pool, wires))) = (self.route, self.rooms.pool(goal.pool)) else {
      let own = visit.refuse(nothing());
      return self.answer(visit, client, own).await;
    };
    let question = Question {
      rooms: self.rooms,
      server: self.server,
      route,
      pool,
      wires: wires.as_ref(),
      path: &goal.path,
      body: self.body,
      idle: goal.idle,
      since: visit.known.started,
      trip: self,
    };
    let mut out = Buffer::default();
    match question.ask(visit, client, &mut out).await {
      Ok(got) => {
        let limits = Limits {
          server: goal.idle,
          client: self.rooms.config().limits.idle_timeout,
        };
        let pass_on = client.pass_on(got, out, &mut visit.known, wires, &limits);
        if pass_on.await {
          Done::Good
        } else {
          Done::Broken
        }
      }
      Err(Failure::Own(own)) => self.answer(visit, client, own).await,
      Err(Failure::Left) => Done::Broken,
    }
  }

  /// Runs the rules. `route` is the one for the path as it came.
  fn choose(&mut self, visit: &mut Visit<'a>, route: Option<&'a Route>) -> Result<Goal<'a>, Own> {
    let counters = self.rooms.counters(&self.server.name);
    let counters = counters.ok_or_else(|| visit.refuse(nothing()))?;
    let (most, rate) = (
      self.server.concurrent_requests,
      self.server.requests_per_second,
    );
    let inside = counters.enter(most, rate, visit.known.started);
    self.inside = Some(inside.map_err(|full| {
      visit.refuse(match full {
        caps::Full::TooMany => Own::failure(
          StatusCode::SERVICE_UNAVAILABLE,
          "too many requests at the same time",
        ),
        caps::Full::TooFast => Own::failure(StatusCode::TOO_MANY_REQUESTS, "too many requests"),
      })
    })?);
    let has_rules = matches!(visit.run(&self.server.rules)?, Next::MoreRules);
    let was_rewritten = std::mem::take(&mut visit.is_rewritten);
    let route = if was_rewritten {
      select_route(self.server, &visit.known.path)
    } else {
      route
    };
    let route = route.ok_or_else(|| visit.refuse(nothing()))?;
    self.route = Some(route);
    visit.known.route = Some(&route.path);
    let most = route.max_request.unwrap_or(u64::MAX);
    if self.body.len() as u64 > most {
      let own = Own::failure(StatusCode::PAYLOAD_TOO_LARGE, "the body is too long");
      return Err(visit.refuse(own));
    }
    if has_rules {
      visit.run(&route.rules)?;
    }
    if let Some(page) = self.page.take().filter(|_| visit.pool.is_none()) {
      return Ok(Goal::Page(page));
    }
    let known = &visit.known;
    let query = known.query.as_deref();
    let path = if visit.is_rewritten {
      // The rules of a route have the last word on its path.
      join(&known.path, query).map(Cow::Owned)
    } else if was_rewritten || route.strip_prefix {
      let path = path_for_backend(route, &known.path, query);
      path.map(|path| Cow::Owned(path.as_str().to_owned()))
    } else if let Cow::Borrowed(_) = known.sent_path {
      Some(Cow::Borrowed(known.request.target))
    } else {
      join(&known.sent_path, query).map(Cow::Owned)
    };
    let path = path.ok_or_else(|| {
      let own = Own::failure(StatusCode::BAD_REQUEST, "the path is not valid");
      visit.refuse(own)
    })?;
    let pool = visit.pool.or(route.pool.as_ref());
    Ok(Goal::Server(Place {
      pool: pool.ok_or_else(|| visit.refuse(nothing()))?,
      path,
      idle: route
        .idle
        .unwrap_or(self.rooms.config().limits.idle_timeout),
    }))
  }

  /// Finds out whether this answer has to be packed, and how. Its headers say so then.
  pub fn fit(
    &self,
    visit: &Visit<'_>,
    head: &mut Head<'_>,
    length: Option<u64>,
  ) -> Option<(Coding, u8)> {
    let compression = self.server.compression.as_ref()?;
    let wishes = Sent(visit.known.headers);
    if self.route.is_some_and(|route| !route.compression) || is_grpc(&wishes) {
      return None;
    }
    let exchange = Exchange {
      wishes: &wishes,
      is_secret: visit.known.scheme == "https",
      is_head: visit.known.request.method == Method::HEAD,
      status: head.status,
      length,
    };
    match exchange.fit(compression, head) {
      Fitting::Pack(coding) => Some((coding, compression.levels.of(coding))),
      // `Plan` keeps out what may have to be unpacked.
      Fitting::AsItIs | Fitting::AsThisClientLikes | Fitting::Unpack(_) => None,
    }
  }

  /// The gateway answers itself.
  async fn answer<W: Way>(
    &self,
    visit: &mut Visit<'a>,
    client: &mut Client<'_, W>,
    own: Own,
  ) -> Done {
    let mut head = Head::own(own.status);
    head.own = own.headers;
    let lists = [
      self.server.rules.as_slice(),
      self.route.map_or(&[][..], |route| &route.rules),
    ];
    finish(self.rooms, visit, lists, "", None, &mut head);
    let length = Some(own.body.len() as u64);
    let packed = match self.fit(visit, &mut head, length) {
      Some((coding, level)) => pack_all(own.body.as_bytes(), coding, level).map(Some),
      None => Ok(None),
    };
    let Ok(packed) = packed else {
      return Done::Broken;
    };
    if own.is_silence {
      (visit.known.bytes, visit.known.finished) = (Some(0), true);
      return Done::Broken;
    }
    let is_empty = matches!(own.status.as_u16(), 204 | 304);
    let framing = if is_empty {
      Framing::Nothing
    } else {
      Framing::Length(packed.as_ref().map_or(own.body.len(), Vec::len))
    };
    let mut out = Buffer::default();
    if own.is_last {
      client.way.end();
    }
    let has_date = head.has(&header::DATE);
    if client
      .way
      .begin(&head, framing, has_date, &mut out)
      .is_err()
    {
      return Done::Broken;
    }
    let body = if is_empty || visit.known.request.method == Method::HEAD {
      &[][..]
    } else {
      packed.as_deref().unwrap_or(own.body.as_bytes())
    };
    visit.known.bytes = Some(body.len() as u64);
    let limit = self.rooms.config().limits.idle_timeout;
    if client.send(limit, &mut out, body, true).await.is_err() {
      return Done::Broken;
    }
    visit.known.finished = true;
    Done::Good
  }
}
