use std::borrow::Cow;
use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::str::from_utf8;
use std::sync::LazyLock;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use std::{future, io};

use bytes::{Bytes, BytesMut};
use http::header::RANGE;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, Uri, Version};
use http_body_util::{BodyExt, Full};
use limentin_config::{Config, FilterMode};
use limentin_dns::{Asked, Finish};
use limentin_expression::{Condition, Facts, Field, Found, Template};
use limentin_forward::Capsules;
use limentin_message::ToClient;
use limentin_mqtt::{Between, Broker, Limits, Rights};
use limentin_nginx_import::{Folder, Options};
use limentin_waf::{Filter, Head};
use limentin_webrtc::{
  Calls, Description, Direction, Host, Place, Report, Secret, Step, Terms, Tunnel,
};
use serde_json::Value;
use tokio::net::UdpSocket;

use crate::pieces::{Stranger, cut, two, wait};

pub type Target = fn(&[u8]);

pub const ALL: &[(&str, Target)] = &[
  ("ai", ai),
  ("calls", calls),
  ("capsules", capsules),
  ("conditions", conditions),
  ("config", config),
  ("descriptions", descriptions),
  ("dns", dns),
  ("dns-answers", dns_answers),
  ("filter", filter),
  ("http1", http1),
  ("http2", http2),
  ("http3", http3),
  ("import", import),
  ("mcp", mcp),
  ("mqtt", mqtt),
  ("names", names),
  ("picker", picker),
  ("requests", requests),
  ("rewrites", rewrites),
  ("socks", socks),
  ("turn", turn),
];

const HERE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);

/// The first line of a request and its headers, one a line. No body.
fn request(bytes: &[u8], with_headers: impl FnOnce(&http::request::Parts, &[u8])) {
  let mut lines = bytes.splitn(4, |byte| *byte == b'\n');
  let (Some(method), Some(target)) = (lines.next(), lines.next()) else {
    return;
  };
  let (Ok(method), Ok(target)) = (Method::from_bytes(method), Uri::try_from(target)) else {
    return;
  };
  let mut headers = HeaderMap::new();
  let sent = lines.next().unwrap_or_default();
  for line in sent.split(|byte| *byte == b'\r').take(64) {
    let Some(colon) = line.iter().position(|byte| *byte == b':') else {
      continue;
    };
    let (name, value) = line.split_at(colon);
    let value = value.get(1..).unwrap_or_default();
    if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(name), HeaderValue::from_bytes(value)) {
      headers.append(name, value);
    }
  }
  let (mut parts, ()) = Request::new(()).into_parts();
  parts.method = method;
  parts.uri = target;
  parts.headers = headers;
  with_headers(&parts, lines.next().unwrap_or_default());
}

fn http1(bytes: &[u8]) {
  let Some((high, low, rest)) = cut(bytes) else {
    return;
  };
  let at = usize::from(u16::from_be_bytes([high, low]));
  limentin_lane::trial::try_heads(rest, at);
  limentin_lane::trial::try_chunks(rest, at);
}

/// A whole connection. Every request gets its body back.
fn http2(bytes: &[u8]) {
  let Some((at_a_time, patience, rest)) = cut(bytes) else {
    return;
  };
  let limits = limentin_http2::Limits {
    head: Duration::from_secs(5),
    idle: Duration::from_secs(5),
  };
  let answer = |head: limentin_message::Head, mut stream: limentin_http2::Stream| async move {
    let whole = future::poll_fn(|cx| stream.poll_whole(cx, usize::from(patience))).await;
    let body = match whole {
      Some(body) => Full::new(body.freeze())
        .map_err(|never| match never {})
        .boxed(),
      None => stream.body().boxed(),
    };
    let method = head.method.clone();
    let _ = head.into_request(Version::HTTP_2, ());
    let _ = limentin_message::answer(&mut stream, Response::new(body), &method, limits.idle).await;
  };
  let client = Stranger::new(rest, at_a_time);
  wait(limentin_http2::serve(
    client,
    limits,
    future::pending(),
    answer,
  ));
}

/// A stream with a request, and one that isn't.
fn http3(bytes: &[u8]) {
  let Some((at_a_time, is_aside, rest)) = cut(bytes) else {
    return;
  };
  let source = Said(Bytes::copy_from_slice(rest), usize::from(at_a_time).max(1));
  if is_aside % 2 == 1 {
    return wait(limentin_quic::try_aside(source));
  }
  let cut = wait(limentin_quic::try_request(source));
  let whole = Said(Bytes::copy_from_slice(rest), rest.len().max(1));
  let whole = wait(limentin_quic::try_request(whole));
  assert_eq!(cut, whole, "it depends on how it is cut");
}

/// So many bytes at a time.
struct Said(Bytes, usize);

impl limentin_quic::Source for Said {
  fn poll_next(
    &mut self,
    _: &mut Context<'_>,
  ) -> Poll<Result<Option<Bytes>, limentin_quic::Ended>> {
    let count = self.1.min(self.0.len());
    let next = self.0.split_to(count);
    Poll::Ready(Ok(Some(next).filter(|next| !next.is_empty())))
  }

  fn stop(&mut self, _: h3::error::Code) {}
}

fn requests(bytes: &[u8]) {
  request(bytes, |parts, rest| {
    let mut answer = parts.headers.clone();
    // No file is longer.
    let length = rest
      .first_chunk()
      .map_or(0, |bytes| u64::from_be_bytes(*bytes) >> 1);
    let _ = limentin_request::check(&parts.headers, &answer);
    let (_, pieces) = limentin_request::fit_to_request(&parts.headers, &mut answer, length, 7);
    assert!(
      pieces.len() <= 1000,
      "a request for ranges makes {} pieces",
      pieces.len()
    );
    if let Some(range) = parts.headers.get(RANGE) {
      let _ = limentin_request::read_content_range(range);
    }
    for version in [Version::HTTP_11, Version::HTTP_2] {
      let mut parts = parts.clone();
      parts.version = version;
      if let Ok(target) = limentin_request::read(&parts) {
        assert!(target.path.starts_with('/'), "{target:?}");
        assert!(!target.path.contains("//"), "{target:?}");
        assert!(
          !target
            .path
            .split('/')
            .any(|part| part == ".." || part == "."),
          "{target:?}"
        );
        assert!(
          !target
            .host
            .contains(|letter: char| letter.is_ascii_uppercase()),
          "{target:?}"
        );
        let again = limentin_request::merge_slashes(&target.sent_path);
        assert_eq!(again, target.path, "{target:?}");
      }
    }
  });
}

fn conditions(bytes: &[u8]) {
  let Some((written, _)) = two(bytes) else {
    return;
  };
  let Ok(text) = from_utf8(written) else { return };
  if let Ok(condition) = Condition::parse(text) {
    assert_eq!(condition.text(), text);
    let _ = (condition.moment(), condition.fields().count());
  }
  if let Ok(template) = Template::parse(text) {
    let _ = (template.moment(), template.as_fixed(), template.has_query());
  }
}

/// The same value wherever a rule asks for one.
struct Always<'a>(&'a str);

impl Facts for Always<'_> {
  fn get(&self, _: &Field) -> Option<Cow<'_, str>> {
    Some(Cow::Borrowed(self.0))
  }
}

/// Rules that write a new address with something of the client in it, and how many `&` are theirs.
static REWRITES: LazyLock<Vec<(Template, Option<usize>)>> = LazyLock::new(|| {
  let texts = [
    ("/a/${query.a}/b", Some(0)),
    ("/a?b=${query.a}&c=1", Some(1)),
    ("/${header.a}?b=${cookie.a}&${user}&c=1", Some(2)),
    ("/a${path}", None),
    ("${path}${with_query}", None),
    ("/a?b=1${and_query}", None),
    ("${sent_target}", None),
  ];
  let parse = |(text, count)| Some((Template::parse(text).ok()?, count));
  texts.into_iter().filter_map(parse).collect()
});

/// Whatever a client says, the address stays one word, and what the config wrote keeps its meaning.
fn rewrites(bytes: &[u8]) {
  let Ok(text) = from_utf8(bytes) else { return };
  assert_eq!(REWRITES.len(), 7, "the templates are right");
  for (template, count) in &*REWRITES {
    let Some((path, query)) = template.fill_target(&Always(text), &Found::default()) else {
      continue;
    };
    let query = query.unwrap_or_default();
    let is_plain = |byte: u8| byte > b' ' && byte != 0x7f && byte != b'#';
    assert!(
      path.bytes().chain(query.bytes()).all(is_plain),
      "{path:?} {query:?}"
    );
    assert!(!path.contains('?'), "{path:?}");
    if let Some(count) = count {
      assert_eq!(query.matches('&').count(), *count, "{query:?}");
    }
  }
}

fn config(bytes: &[u8]) {
  let Ok(text) = from_utf8(bytes) else { return };
  let _ = Config::parse(text);
}

struct OneFile<'a>(&'a str);

impl Folder for OneFile<'_> {
  fn read(&self, _: &Path) -> Result<String, String> {
    Ok(self.0.to_owned())
  }

  fn list(&self, _: &Path) -> Vec<String> {
    vec!["a.conf".to_owned()]
  }

  // So each file can include itself.
  fn is_file(&self, path: &Path) -> bool {
    path.extension().is_some_and(|end| end == "conf")
  }
}

fn import(bytes: &[u8]) {
  let Ok(text) = from_utf8(bytes) else { return };
  let folder = OneFile(text);
  let _ = limentin_nginx_import::import(
    &folder,
    Path::new("/etc/nginx/nginx.conf"),
    Options { ports: Vec::new() },
  );
}

/// Whoever reads the same bytes in other pieces must come to the same.
fn names(bytes: &[u8]) {
  let Some((at_a_time, _, said)) = cut(bytes) else {
    return;
  };
  let read = |at_a_time| {
    let mut stranger = Stranger::new(said, at_a_time);
    let named = wait(limentin_client::read_header(&mut stranger)).ok()?;
    Some((
      named.map(|named| (named.client, named.private_link)),
      stranger.says.len(),
    ))
  };
  assert_eq!(read(at_a_time), read(u8::MAX));
}

fn socks(bytes: &[u8]) {
  let Some((at_a_time, password, said)) = cut(bytes) else {
    return;
  };
  let mut client = Stranger::new(said, at_a_time);
  wait(async {
    if limentin_forward::greet(&mut client, password % 2 == 0)
      .await
      .is_ok()
    {
      let _ = limentin_forward::read_request(&mut client).await;
    }
  });
  if let Ok(text) = from_utf8(said) {
    let _ = limentin_forward::Destination::read_authority(text);
    let _ = limentin_forward::read_udp_path(text);
  }
}

fn capsules(bytes: &[u8]) {
  let Some((at_a_time, _, said)) = cut(bytes) else {
    return;
  };
  let read = |at_a_time: u8| {
    let mut capsules = Capsules::default();
    let mut found = Vec::new();
    for piece in said.chunks(usize::from(at_a_time).max(1)) {
      capsules.push(piece);
      loop {
        match capsules.take() {
          Ok(Some(capsule)) => found.push(capsule),
          Ok(None) => break,
          Err(_) => return (found, true),
        }
      }
    }
    (found, false)
  };
  assert_eq!(read(at_a_time), read(u8::MAX));
  let _ = limentin_forward::read_payload(&Bytes::copy_from_slice(said));
}

fn mqtt(bytes: &[u8]) {
  let Some((at_a_time, strict, rest)) = cut(bytes) else {
    return;
  };
  let Some((device, broker)) = two(rest) else {
    return;
  };
  let mut client = Stranger::new(device, at_a_time);
  let limits = Limits {
    largest: 4096,
    messages_per_second: (strict % 4 == 1).then_some(3),
    silence: Duration::from_secs(60),
    strict: strict % 2 == 0,
  };
  wait(async {
    let mut rest = BytesMut::new();
    let Ok(connect) = limentin_mqtt::read_connect(&mut client, &mut rest).await else {
      return;
    };
    let Ok(broker) = Broker::meet(Stranger::new(broker, at_a_time), &connect).await else {
      return;
    };
    let between = Between {
      client,
      rest,
      broker,
    };
    let events = Cell::new(0_usize);
    let hear = |_: limentin_mqtt::Event<'_>| events.set(events.get() + 1);
    let pace = |_| Duration::ZERO;
    limentin_mqtt::carry(
      between,
      &connect,
      rights(),
      limits,
      pace,
      hear,
      future::pending(),
    )
    .await;
    assert!(events.get() <= bytes.len(), "more messages than bytes");
  });
}

fn rights() -> Rights {
  static RIGHTS: LazyLock<Rights> = LazyLock::new(|| {
    let filters = |filters: &[&str]| {
      filters
        .iter()
        .filter_map(|text| limentin_mqtt::Filter::read(text))
        .collect()
    };
    Rights {
      publish: Some(filters(&["a/+/b", "c/#"])),
      subscribe: Some(filters(&["a/#", "d"])),
    }
  });
  RIGHTS.clone()
}

fn dns(bytes: &[u8]) {
  let Ok(asked) = Asked::read(bytes) else {
    return;
  };
  let _ = (asked.host(), asked.subnet(), asked.is_for_servers());
  let largest = asked.largest_datagram();
  for code in [limentin_dns::Code::NXDOMAIN, limentin_dns::Code::REFUSED] {
    let how = Finish {
      can_recurse: true,
      largest: Some(largest),
      is_for_subnet: true,
      over_tcp: false,
    };
    let answer = limentin_dns::only(code, &asked, how);
    assert!(
      answer.len() <= largest.max(512),
      "{} bytes for {largest}",
      answer.len()
    );
    assert!(
      Asked::read(&answer).is_err(),
      "an answer that is a question"
    );
  }
  let question = limentin_dns::ask(&asked, 7);
  let again = Asked::read(&question).ok();
  let again = again.expect("what we ask is a question");
  assert_eq!((again.key, again.rtype), (asked.key.clone(), asked.rtype));
  let _ = limentin_dns::wrong_version(&asked);
  let _ = limentin_dns::answer_of_rule("192.0.2.1, 2001:db8::1", &asked);
}

fn dns_answers(bytes: &[u8]) {
  let Some((question, answer)) = two(bytes) else {
    return;
  };
  let _ = (
    limentin_dns::records_of(answer),
    limentin_dns::lifetime(answer),
  );
  let _ = limentin_dns::is_cut(answer);
  let Ok(asked) = Asked::read(question) else {
    return;
  };
  let Some(id) = answer.first_chunk().map(|id| u16::from_be_bytes(*id)) else {
    return;
  };
  if let Some(reply) = limentin_dns::read_answer(answer, id, &asked) {
    let Some(bytes) = reply.build(&asked) else {
      return;
    };
    let how = Finish {
      can_recurse: true,
      largest: Some(1232),
      is_for_subnet: false,
      over_tcp: false,
    };
    let finished = limentin_dns::finish(bytes, &asked, how);
    assert!(finished.len() <= 1232, "{} bytes", finished.len());
  }
}

struct NoWay;

impl Host for NoWay {
  fn dial(&self, _: SocketAddr, _: SocketAddr) -> io::Result<UdpSocket> {
    Err(io::ErrorKind::Unsupported.into())
  }

  fn is_over(&self, _: &Report) {}

  fn about(&self) -> String {
    String::new()
  }
}

/// A call as a server describes it, then packets with their lengths in front.
fn calls(bytes: &[u8]) {
  let Some((description, mut packets)) = two(bytes) else {
    return;
  };
  let text = String::from_utf8_lossy(description);
  let limits = limentin_webrtc::Limits {
    calls: 4,
    calls_per_client: 4,
    paths: 4,
    silence: Duration::from_secs(30),
  };
  let calls = Calls::new(limits);
  let client = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 7).into(), 4000);
  let Ok(call) = calls.announce("server".to_owned(), HERE, client.ip(), Box::new(NoWay)) else {
    return;
  };
  calls.describe(&call, &Description::read(&text, Some(HERE.ip())));
  let now = Instant::now();
  while let Some((packet, rest)) = two(packets) {
    let _ = calls.let_in(packet, client);
    let _ = calls.is_for_another(packet, 1);
    call.pass(Direction::FromClient, [packet].into_iter(), now);
    call.pass(Direction::ToClient, [packet].into_iter(), now);
    if rest.len() == packets.len() {
      break;
    }
    packets = rest;
  }
  let _ = (call.report(), calls.sums());
}

fn descriptions(bytes: &[u8]) {
  let Some((_, which, text)) = cut(bytes) else {
    return;
  };
  let Ok(text) = from_utf8(text) else { return };
  let kind = if which % 2 == 0 {
    "application/sdp"
  } else {
    "application/json"
  };
  let messages = limentin_webrtc::messages(kind).expect("both are known");
  let ours = [SocketAddr::new(Ipv4Addr::new(203, 0, 113, 1).into(), 443)];
  let place = Place {
    ours: &ours,
    server: HERE.ip(),
  };
  if let Some(changed) = messages.to_client(text, place) {
    let _ = changed;
  }
  let _ = messages.to_server(text);
}

fn turn(bytes: &[u8]) {
  let Some((at_a_time, _, said)) = cut(bytes) else {
    return;
  };
  let terms = Terms {
    secret: Secret::new(b"secret"),
    ours: vec![HERE],
  };
  let mut tunnel = Tunnel::new(terms, HERE);
  let mut buffer = BytesMut::new();
  for piece in said.chunks(usize::from(at_a_time).max(1)) {
    buffer.extend_from_slice(piece);
    loop {
      let before = buffer.len();
      match tunnel.take(&mut buffer) {
        Ok(Some(Step::Goodbye(_))) | Err(_) => return,
        Ok(Some(_)) => assert!(buffer.len() < before, "a step without a byte"),
        Ok(None) => break,
      }
    }
  }
}

/// A stream of a model that speaks like Anthropic, for a client that speaks like OpenAI.
fn ai(bytes: &[u8]) {
  let Some((at_a_time, _, said)) = cut(bytes) else {
    return;
  };
  let read = |at_a_time: u8| {
    let mut events = limentin_ai::Events::new(4096);
    let mut stream = limentin_ai::Stream::new(7, true);
    let mut tokens = limentin_ai::Tokens::default();
    let mut told = Vec::new();
    for piece in said.chunks(usize::from(at_a_time).max(1)) {
      events.add(piece);
      while let Some(event) = events.next() {
        let _ = limentin_ai::listen(&event, &mut tokens);
        told.push(stream.translate(&event));
      }
      if events.is_too_long() {
        return None;
      }
    }
    Some(told)
  };
  if said.len() < 4096 {
    assert_eq!(read(at_a_time), read(u8::MAX));
  }
  if let Ok(chat) = limentin_ai::Object::parse(said) {
    if let Ok(translated) = limentin_ai::translate_request(&chat, "model") {
      let _ = translated;
    }
  }
  if let Ok(value) = serde_json::from_slice::<Value>(said) {
    let _ = (
      limentin_ai::translate_answer(&value, 7),
      limentin_ai::translate_error(&value),
    );
  }
}

fn mcp(bytes: &[u8]) {
  let Some((at_a_time, which, said)) = cut(bytes) else {
    return;
  };
  if let Ok(call) = limentin_ai::call_of(said, None, None) {
    let _ = limentin_ai::refuse_call(&call);
  }
  let tools = limentin_ai::Tools {
    allow: vec!["read*".into()],
    deny: vec!["read_secret".into()],
  };
  let kind = if which % 2 == 0 {
    limentin_ai::Kinds::Json
  } else {
    limentin_ai::Kinds::Events
  };
  let mut list = limentin_ai::ToolList::new(tools, kind);
  let mut out = Vec::new();
  for piece in said.chunks(usize::from(at_a_time).max(1)) {
    let Ok(piece) = list.add(piece) else {
      return;
    };
    out.extend_from_slice(&piece);
  }
  out.extend_from_slice(&list.end());
  // Whatever a client understands as the list of tools has no forbidden one in it.
  if which % 2 == 0
    && let Ok(answer) = serde_json::from_slice::<Value>(&out)
    && let Some(tools) = answer.pointer("/result/tools").and_then(Value::as_array)
  {
    assert!(
      !tools
        .iter()
        .any(|tool| tool.get("name") == Some(&"read_secret".into())),
      "{answer}"
    );
  }
}

fn picker(bytes: &[u8]) {
  let mut hearing = limentin_ai::Hearing::new(false);
  let mut rest = bytes;
  while let Some((message, later)) = two(rest) {
    if hearing.hear(message).is_err() || later.len() == rest.len() {
      break;
    }
    rest = later;
  }
  let _ = hearing.picked();
  let _ = hearing.into_body();
}

fn filter(bytes: &[u8]) {
  static FILTER: LazyLock<Filter> = LazyLock::new(|| {
    let config = "pools = [{ name = 'a', servers = ['127.0.0.1:9'] }]\n\
      filters = [{ name = 'usual' }]\n\
      [[virtual_servers]]\nname = 'a'\nlisten = '127.0.0.1:18480'\n\
      routes = [{ path = '/', pool = 'a' }]\nrules = [{ filter = 'usual' }]\n";
    let config = Config::parse(config).expect("a config");
    Filter::load(config.filters.first().expect("a filter")).expect("the rules")
  });
  request(bytes, |parts, body| {
    let Ok(target) = limentin_request::read(parts) else {
      return;
    };
    let uri = parts.uri.path_and_query().map_or("/", |uri| uri.as_str());
    let head = Head {
      client: HERE,
      method: parts.method.as_str(),
      version: parts.version,
      uri,
      path: &target.path,
      host: &target.host,
      headers: &parts.headers,
    };
    let mut check = FILTER.check(&head, Some(body), FilterMode::Block);
    FILTER.check_answer(&mut check, (200, &parts.headers), body);
  });
}
