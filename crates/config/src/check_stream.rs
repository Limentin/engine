use std::net::SocketAddr;
use std::time::Duration;

use limentin_base::Name;
use limentin_expression::{Field, Moment};

use crate::check::{
  Result, above_zero, check_alpn, check_hosts, check_listen, check_name, check_protocol, count,
  seconds, wrong,
};
use crate::check_rule::Names;
use crate::{
  Action, AnswerBody, Balance, Check, Datagrams, Key, Listener, Pool, Protocol, ProxyProtocol,
  Rule, Source, StartTls, StickyBy, Stream, Traces, VirtualServer, file, is_behind,
};

/// Databases and other long connections are often silent for minutes.
const TCP_IDLE: u32 = 600;
const UDP_IDLE: u32 = 60;

pub fn check_start(what: &str, text: Option<&str>) -> Result<Option<StartTls>> {
  match text {
    None => Ok(None),
    Some("postgres") => Ok(Some(StartTls::Postgres)),
    Some(other) => wrong(format!("{what}: start_tls is postgres, not {other:?}")),
  }
}

pub fn check_stream(stream: file::Stream, known: &Names) -> Result<Stream> {
  let name = check_name("stream", &stream.name)?;
  let what = format!("stream {name}");
  let protocol = check_protocol(&what, &stream.protocol)?;
  let is_udp = protocol == Protocol::Udp;
  let has_tls_options = stream.pass_tls
    || stream.start_tls.is_some()
    || !stream.hosts.is_empty()
    || !stream.alpn.is_empty();
  if is_udp && has_tls_options {
    return wrong(format!(
      "{what}: hosts, pass_tls, start_tls and alpn are only for TCP"
    ));
  }
  if stream.answers.is_none() && stream.answer_timeout_ms.is_some() {
    return wrong(format!("{what}: answer_timeout_ms needs answers"));
  }
  if !is_udp && stream.answers.is_some() {
    return wrong(format!("{what}: answers is only for UDP"));
  }
  if stream.pass_tls && !stream.alpn.is_empty() {
    return wrong(format!("{what}: with pass_tls, the server has the alpn"));
  }
  let pool = stream
    .pool
    .as_deref()
    .map(|pool| check_name("pool", pool))
    .transpose()?;
  if let Some(pool) = pool.as_ref().filter(|pool| !known.pools.contains(*pool)) {
    return wrong(format!("{what}: there is no pool named {pool}"));
  }
  let rules = known.rules(&what, &stream.policies, stream.rules)?;
  for rule in &rules {
    check_stream_rule(rule, known, stream.pass_tls, is_udp)?;
  }
  let ends = |rule: &Rule| {
    let mut actions = rule.actions.iter();
    rule.when.is_none()
      && actions
        .any(|action| matches!(action, Action::Pool(_) | Action::Answer(_) | Action::Refuse))
  };
  if pool.is_none() && !rules.iter().any(ends) {
    return wrong(format!(
      "{what}: it needs a pool, or a rule without a condition that gives the answer"
    ));
  }
  Ok(Stream {
    protocol,
    listen: check_listen(&what, &stream.listen.0)?,
    enabled: stream.enabled,
    hosts: check_hosts(&what, &stream.hosts)?,
    pass_tls: stream.pass_tls,
    start_tls: check_start(&what, stream.start_tls.as_deref())?,
    alpn: check_alpn(&what, stream.alpn)?,
    pool,
    rules,
    keep_port: stream.keep_port,
    idle: seconds(
      &format!("{what}: idle_seconds"),
      stream
        .idle_seconds
        .unwrap_or(if is_udp { UDP_IDLE } else { TCP_IDLE }),
    )?,
    connections: stream
      .connections
      .map(|most| count(&format!("{what}: connections"), most))
      .transpose()?,
    connections_per_second: stream
      .connections_per_second
      .map(|most| above_zero(&format!("{what}: connections_per_second"), most))
      .transpose()?,
    datagrams: Datagrams {
      answers: stream
        .answers
        .map(|answers| above_zero(&format!("{what}: answers"), answers))
        .transpose()?,
      answer_timeout: Duration::from_millis(u64::from(above_zero(
        &format!("{what}: answer_timeout_ms"),
        stream.answer_timeout_ms.unwrap_or(1000),
      )?)),
    },
    dns: false,
    name,
  })
}

/// A connection has no path, no headers and no status.
fn check_stream_rule(rule: &Rule, known: &Names, pass_tls: bool, is_udp: bool) -> Result<()> {
  let place = &rule.place;
  let only_http = |what: &'static str, name: &Name| {
    if known.only_http.contains(&(what, name.clone())) {
      return wrong(format!(
        "{place}: {what} {name} looks at something that a stream doesn't have"
      ));
    }
    Ok(())
  };
  let check_field = |field: &Field| match field {
    Field::Table(name) => only_http("table", name),
    Field::Split(name) => only_http("split", name),
    Field::Counter(name) => only_http("counter", name),
    field if field.is_for_streams() => Ok(()),
    field => wrong(format!("{place}: a stream has no {}", field.name())),
  };
  if rule.moment != Moment::Request {
    return wrong(format!(
      "{place}: a rule for a stream runs before anything was sent"
    ));
  }
  for field in rule.when.iter().flat_map(|when| when.fields()) {
    check_field(field)?;
  }
  for action in &rule.actions {
    match action {
      Action::Limit(name) => only_http("limiter", name)?,
      Action::Count(name) => only_http("counter", name)?,
      Action::Plugin(_) if is_udp => {
        return wrong(format!("{place}: a plugin sees TCP connections, not UDP"));
      }
      Action::Plugin(name) => only_http("plugin", name)?,
      Action::Pool(_) | Action::Refuse => {}
      Action::Answer(_) if pass_tls => {
        return wrong(format!(
          "{place}: with pass_tls the gateway can't speak to the client, only refuse it"
        ));
      }
      Action::Answer(answer) => {
        if let AnswerBody::Text(text) = &answer.body {
          for field in text.fields() {
            check_field(field)?;
          }
        }
      }
      _ => {
        return wrong(format!(
          "{place}: a stream only knows limit, count, pool, plugin, answer and refuse"
        ));
      }
    }
  }
  Ok(())
}

/// Whether those who share an address can be told apart.
pub fn check_neighbours(
  streams: &[Stream],
  virtual_servers: &[VirtualServer],
  listeners: &[Listener],
) -> Result<()> {
  let tcp = |stream: &&Stream| stream.enabled && stream.protocol == Protocol::Tcp;
  for stream in streams.iter().filter(tcp) {
    let what = format!("stream {}", stream.name);
    for listen in &stream.listen {
      let mut listeners = listeners.iter();
      let has_tls = listeners.any(|one| one.address == *listen && one.tls.is_some());
      if !has_tls
        && !stream.pass_tls
        && (!stream.hosts.is_empty() || stream.start_tls.is_some() || !stream.alpn.is_empty())
      {
        return wrong(format!(
          "{what}: hosts, start_tls and alpn need TLS, so write pass_tls = true, or a listener \
             for {listen} with tls"
        ));
      }
      let mut servers = virtual_servers.iter();
      let has_http = servers.any(|one| one.enabled && one.listen.contains(listen));
      if has_http && (stream.hosts.is_empty() || !has_tls || stream.start_tls.is_some()) {
        return wrong(format!(
          "{what}: a virtual server is on {listen} too, so the stream needs hosts and the listener \
           needs tls"
        ));
      }
      let others = streams.iter().filter(tcp);
      let mut others = others.filter(|other| other.listen.contains(listen));
      if others.any(|other| other.start_tls != stream.start_tls) {
        return wrong(format!(
          "{what}: all streams on {listen} need the same start_tls"
        ));
      }
    }
  }
  Ok(())
}

/// Whether the interface of each address can be kept. The system gives us one socket for all
/// addresses of a port, and it can't say then through which interface something came.
pub fn check_interfaces(all: &[(SocketAddr, Option<&String>)]) -> Result<()> {
  let addresses = || all.iter().map(|(address, _)| *address);
  for (address, interface) in all {
    let shares = is_behind(*address, addresses())
      || addresses().any(|other| is_behind(other, std::iter::once(*address)));
    if interface.is_some() && shares {
      return wrong(format!(
        "listener {address}: with interface, no other address can have the same port"
      ));
    }
  }
  Ok(())
}

/// Whether all that the texts for `hash` name is known when a server is chosen.
pub fn check_hash_texts(pools: &[Pool], streams: &[Stream], known: &Names) -> Result<()> {
  for pool in pools {
    let Balance::HashText(text) = &pool.balance else {
      continue;
    };
    let place = format!("pool {}: hash", pool.name);
    known.fields(&place, text.fields())?;
    if known.moment(text.fields()) != Moment::Request {
      return wrong(format!("{place} must be known when the request comes"));
    }
    for stream in streams.iter().filter(|stream| uses(stream, &pool.name)) {
      let what = format!("stream {}: pool {}", stream.name, pool.name);
      let lacks = |what: &'static str, name: &Name| known.only_http.contains(&(what, name.clone()));
      let is_missing = |field: &&Field| match field {
        Field::Table(name) => lacks("table", name),
        Field::Split(name) => lacks("split", name),
        Field::Counter(name) => lacks("counter", name),
        field => !field.is_for_streams(),
      };
      if let Some(field) = text.fields().find(is_missing) {
        return wrong(format!("{what}: hash: a stream has no {}", field.name()));
      }
    }
  }
  Ok(())
}

/// Whether the stream sends connections there, always or by a rule.
pub fn uses(stream: &Stream, pool: &Name) -> bool {
  let mut chosen = stream.rules.iter().flat_map(|rule| &rule.actions);
  stream.pool.as_ref() == Some(pool)
    || chosen.any(|action| matches!(action, Action::Pool(name) if name == pool))
}

/// Whether each pool can do what those who use it need.
pub fn check_pools(
  streams: &[Stream],
  virtual_servers: &[VirtualServer],
  traces: Option<&Traces>,
  pools: &[Pool],
) -> Result<()> {
  let find = |name: &Name| pools.iter().find(|pool| pool.name == *name);
  for stream in streams {
    let chosen = stream.rules.iter().flat_map(|rule| &rule.actions);
    let chosen = chosen.filter_map(|action| match action {
      Action::Pool(pool) => Some(pool),
      _ => None,
    });
    for pool in stream.pool.iter().chain(chosen).filter_map(find) {
      // Whatever way a client asks, the way to the servers is UDP or TLS.
      if stream.dns && (stream.protocol == Protocol::Tcp) != pool.tls.is_some() {
        continue;
      }
      check_stream_pool(stream, pool)?;
    }
  }
  for server in virtual_servers {
    let routes = server.routes.iter();
    let rules = routes.clone().flat_map(|route| &route.rules);
    let actions = server
      .rules
      .iter()
      .chain(rules)
      .flat_map(|rule| &rule.actions);
    let chosen = actions.filter_map(|action| match action {
      Action::Pool(pool) => Some(pool),
      Action::Ask(ask) => Some(&ask.pool),
      Action::CopyTo(copy) => Some(&copy.pool),
      Action::Fetch(fetch) => Some(&fetch.pool),
      _ => None,
    });
    let of_routes = routes.filter_map(|route| route.pool.as_ref());
    for pool in of_routes.chain(chosen).filter_map(find) {
      check_http_pool(&format!("virtual server {}", server.name), pool)?;
    }
  }
  match traces.and_then(|traces| find(&traces.pool)) {
    Some(pool) => {
      check_no_hash_text("traces", pool)?;
      check_http_pool("traces", pool)
    }
    None => Ok(()),
  }
}

/// For those who ask a pool about something else than the request of a client.
pub fn check_no_hash_text(user: &str, pool: &Pool) -> Result<()> {
  match &pool.balance {
    Balance::HashText(_) => wrong(format!(
      "pool {}: hash with values such as ${{host}} is about requests of clients, and {user} sends \
       its own",
      pool.name
    )),
    _ => Ok(()),
  }
}

pub fn check_http_pool(user: &str, pool: &Pool) -> Result<()> {
  let start = pool.tls.as_ref().and_then(|tls| tls.start);
  let what = match (&pool.source, start) {
    // Requests of several clients share a connection.
    (Source::Client, _) => "source = \"client\"",
    (_, Some(_)) => "start_tls",
    _ => return Ok(()),
  };
  wrong(format!(
    "pool {}: {what} is only for streams, and {user} uses it",
    pool.name
  ))
}

fn check_stream_pool(stream: &Stream, pool: &Pool) -> Result<()> {
  let what = format!("stream {}: pool {}", stream.name, pool.name);
  match (&pool.balance, pool.sticky.as_ref().map(|sticky| &sticky.by)) {
    (Balance::Hash(key), _) | (_, Some(StickyBy::Table { key, .. })) if *key != Key::Client => {
      return wrong(format!(
        "{what} looks at requests, for streams it can only go by client, or by a text with values that a \
         stream has"
      ));
    }
    (Balance::HashText(_), _) if stream.dns => {
      return wrong(format!(
        "{what}: for questions of DNS, hash can only be client"
      ));
    }
    (_, Some(StickyBy::OwnCookie(_))) => {
      return wrong(format!("{what} sets a cookie, which a stream doesn't have"));
    }
    _ => {}
  }
  if stream.pass_tls && pool.tls.is_some() {
    return wrong(format!(
      "{what} has tls, but with pass_tls the client already speaks it"
    ));
  }
  if stream.protocol == Protocol::Udp {
    if pool.tls.is_some() {
      return wrong(format!("{what} has tls, which UDP doesn't"));
    }
    if pool.send_proxy_protocol == Some(ProxyProtocol::V1) {
      return wrong(format!("{what}: for UDP, the PROXY protocol has to be v2"));
    }
    let check = pool.health.as_ref().map(|health| &health.check);
    if check == Some(&Check::Connect) {
      return wrong(format!(
        "{what}: this health check needs TCP. For UDP, write dns, command, or send with \
         protocol = \"udp\""
      ));
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::Config;

  const GOOD: &str = r#"
    [[streams]]
    name = "db"
    listen = "127.0.0.1:5432"
    start_tls = "postgres"
    alpn = ["postgresql"]
    pool = "db"
    rules = [
      { when = 'table.friends != "yes"', refuse = true },
      { limit = "each" },
    ]
    [[streams]]
    name = "dns"
    protocol = "udp"
    listen = "127.0.0.1:53"
    answers = 1
    pool = "dns"
    [[streams]]
    name = "by-host"
    listen = "127.0.0.1:443"
    hosts = ["*.a.com"]
    pass_tls = true
    pool = "db"
    [[streams]]
    name = "ports"
    listen = "[::1]:6000-6002"
    keep_port = true
    pool = "db"
    [[streams]]
    name = "wide"
    listen = "0.0.0.0:443"
    pool = "db"
    [[virtual_servers]]
    name = "web"
    listen = "127.0.0.1:443"
    routes = [{ path = "/", pool = "web" }]

    [[tables]]
    name = "friends"
    by = "${client}"
    entries = { "10.0.0.1" = "yes" }
    [[limiters]]
    name = "each"
    by = "${client}"
    requests = 10
    [[certificates]]
    name = "a"
    certificate = "a.pem"
    key = "a.key"
    [[listeners]]
    address = "127.0.0.1:5432"
    tls = { certificates = ["a"] }
    [[listeners]]
    address = "127.0.0.1:443"
    tls = { certificates = ["a"] }
    [[listeners]]
    address = "127.0.0.1:53"
    protocol = "udp"
    receive_buffer = 1000000

    [[pools]]
    name = "db"
    servers = ["127.0.0.1:1"]
    source = ["127.0.0.2", "127.0.0.3"]
    [[pools]]
    name = "dns"
    servers = ["127.0.0.1:2"]
    health = { dns = "a.com" }
    agent = { port = 7000 }
    [[pools]]
    name = "web"
    servers = ["127.0.0.1:3"]
  "#;

  #[test]
  fn reads_a_good_config() {
    let config = Config::parse(GOOD).unwrap_or_else(|error| panic!("{error}"));
    let [db, dns, _, ports, _] = config.streams.as_slice() else {
      panic!("not five");
    };
    assert_eq!(db.idle, Duration::from_secs(600));
    assert_eq!(dns.datagrams.answers, Some(1));
    let addresses: Vec<SocketAddr> = (6000..=6002)
      .map(|port| SocketAddr::new("::1".parse().expect("an address"), port))
      .collect();
    assert_eq!(ports.listen, addresses);
    assert_eq!(config.listeners.len(), 6);
    let udp = config.udp_listeners.first().expect("one");
    assert_eq!(udp.receive_buffer, Some(1_000_000));
  }

  #[test]
  fn refuses_what_a_stream_can_not_do() {
    for (from, to, words) in [
      ("table.friends != \"yes\"", "path == \"/\"", "has no path"),
      ("refuse = true", "rewrite = \"/\"", "only knows limit"),
      (
        "refuse = true",
        "answer = { text = \"${host}\" }",
        "has no host",
      ),
      (
        "refuse = true",
        "answer = { text = \"${server}\" }",
        "isn't there yet",
      ),
      (
        "by = \"${client}\"\n    requests",
        "by = \"${header.x-key}\"\n    requests",
        "limiter each looks at",
      ),
      (
        "by = \"${client}\"\n    entries",
        "by = \"${path}\"\n    entries",
        "table friends looks at",
      ),
      ("hosts = [\"*.a.com\"]", "", "already has"),
      (
        "start_tls = \"postgres\"",
        "start_tls = \"smtp\"",
        "start_tls is postgres",
      ),
      ("6000-6002", "6000-7000", "at most 1000 ports"),
      ("6000-6002", "6002-6000", "not an address"),
      ("6000-6002", "0-2", "not an address"),
      (
        "    [[listeners]]\n    address = \"127.0.0.1:443\"\n    tls = { certificates = [\"a\"] }",
        "",
        "listener needs tls",
      ),
      (
        "address = \"127.0.0.1:443\"",
        "address = \"127.0.0.1:443\"\ninterface = \"eth0\"",
        "no other address",
      ),
      ("answers = 1", "hosts = [\"a\"]", "only for TCP"),
      ("keep_port = true", "answers = 1", "only for UDP"),
      ("keep_port = true", "hosts = [\"a\"]", "need TLS"),
      ("name = \"ports\"", "name = \"web\"", "has this name"),
      (
        "listen = \"[::1]:6000-6002\"",
        "listen = \"127.0.0.1:5432\"",
        "already has",
      ),
      (
        "listen = \"[::1]:6000-6002\"\n    keep_port = true",
        "listen = \"127.0.0.1:5432\"\n    hosts = [\"b\"]",
        "same start_tls",
      ),
      ("health = { dns = \"a.com\" }", "health = {}", "needs TCP"),
      (
        "health = { dns = \"a.com\" }",
        "send_proxy_protocol = \"v1\"",
        "has to be v2",
      ),
      (
        "health = { dns = \"a.com\" }",
        "tls = {}",
        "which UDP doesn't",
      ),
      (
        "source = [\"127.0.0.2\", \"127.0.0.3\"]",
        "tls = {}",
        "already speaks it",
      ),
      (
        "source = [\"127.0.0.2\", \"127.0.0.3\"]",
        "source = \"eth0\"",
        "source is",
      ),
      (
        "source = [\"127.0.0.2\", \"127.0.0.3\"]",
        "sticky = { by = \"own-cookie\" }",
        "sets a cookie",
      ),
      (
        "source = [\"127.0.0.2\", \"127.0.0.3\"]",
        "balance = \"hash\"\nhash = \"path\"",
        "only go by client",
      ),
      (
        "source = [\"127.0.0.2\", \"127.0.0.3\"]",
        "balance = \"hash\"\nhash = \"${client}${path}\"",
        "a stream has no path",
      ),
      (
        "servers = [\"127.0.0.1:3\"]",
        "servers = [\"127.0.0.1:3\"]\nsource = \"client\"",
        "only for streams",
      ),
      (
        "receive_buffer = 1000000",
        "backlog = 5",
        "with UDP it only has",
      ),
      (
        "protocol = \"udp\"\n    receive",
        "receive",
        "nothing listens there",
      ),
    ] {
      assert!(GOOD.contains(from), "{from:?} is not in the good config");
      let Err(error) = Config::parse(&GOOD.replacen(from, to, 1)) else {
        panic!("{to:?} is not refused");
      };
      let error = error.to_string();
      assert!(error.contains(words), "{error:?} doesn't say {words:?}");
    }
  }
}
