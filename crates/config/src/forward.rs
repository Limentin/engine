//! Forward proxies: the gateway the other way round, for programs inside that want to reach the
//! internet.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use http::uri::Authority;
use limentin_base::Name;
use limentin_expression::{Field, Moment, Network};

use crate::check::{
  Result, above_zero, check_host, check_listen, check_name, check_pool_tls, check_source, count,
  seconds, wrong,
};
use crate::check_rule::{Names, known};
use crate::file_forward as file;
use crate::{Action, HostPattern, Listener, PoolTls, Rule, Source, read_range};

/// Addresses where clients ask for a way to somewhere else. Nothing is allowed that isn't listed.
#[derive(Clone, Debug)]
pub struct ForwardProxy {
  pub name: Name,
  /// At least one. Nobody else has them.
  pub listen: Vec<SocketAddr>,
  pub enabled: bool,
  pub http: bool,
  pub socks5: bool,
  /// Clients that don't know about it. The network brings their connections here.
  pub transparent: Option<Transparent>,
  /// Who may ask at all. At least one.
  pub clients: Vec<Network>,
  pub sign_in: ProxySignIn,
  /// At least one. The first that fits counts.
  pub allow: Vec<Allow>,
  /// They run after that, and can only refuse, limit and count.
  pub rules: Vec<Rule>,
  pub source: Source,
  pub next: Option<NextProxy>,
  pub connections: Option<usize>,
  pub connections_per_second: Option<u32>,
  pub connections_per_client: usize,
  /// How long nothing may move in a tunnel.
  pub idle: Duration,
  pub udp_idle: Duration,
}

/// How connections come that were meant for somebody else. Only Linux can do it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transparent {
  /// `iptables` with `REDIRECT` changed where they go, and the system remembers what it was.
  Redirect,
  /// `iptables` with `TPROXY` changed nothing, so the address of the connection is the one that the
  /// client meant.
  Tproxy,
}

/// What a client may show to get in. Any of them will do, and without any, its address is enough.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProxySignIn {
  pub passwords: Option<PathBuf>,
  /// Of the config's `[[tokens]]`.
  pub tokens: Option<Name>,
  pub certificates: bool,
}

impl ProxySignIn {
  #[must_use]
  pub fn is_needed(&self) -> bool {
    *self != Self::default()
  }
}

/// Destinations, and who may reach them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Allow {
  /// Every name.
  pub any_name: bool,
  pub names: Vec<HostPattern>,
  /// For clients that ask for an address instead of a name.
  pub networks: Vec<Network>,
  /// Always the first and the last of a range.
  pub ports: Vec<(u16, u16)>,
  /// Empty: all clients of the proxy.
  pub clients: Vec<Network>,
  /// Empty: everybody who signed in.
  pub users: Vec<String>,
  /// Networks that aren't the internet, and may be reached all the same. All others stay closed,
  /// also when a name leads there.
  pub private: Vec<Network>,
  pub udp: bool,
  /// Without the next proxy.
  pub direct: bool,
}

/// Another proxy that we ask, instead of going there ourselves.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NextProxy {
  /// With a port.
  pub address: Authority,
  pub tls: Option<PoolTls>,
  /// Our name there, and the file with the password.
  pub sign_in: Option<(String, PathBuf)>,
}

pub fn check_forward_proxy(proxy: file::ForwardProxy, names: &Names) -> Result<ForwardProxy> {
  let name = check_name("forward proxy", &proxy.name)?;
  let what = format!("forward proxy {name}");
  let transparent = match proxy.transparent.as_deref() {
    None => None,
    Some("redirect") => Some(Transparent::Redirect),
    Some("tproxy") => Some(Transparent::Tproxy),
    Some(other) => {
      return wrong(format!(
        "{what}: transparent is redirect or tproxy, not {other:?}"
      ));
    }
  };
  let (mut http, mut socks5) = (false, false);
  for protocol in &proxy.protocols {
    match protocol.as_str() {
      "http" => http = true,
      "socks5" => socks5 = true,
      other => {
        return wrong(format!(
          "{what}: protocols are http and socks5, not {other:?}"
        ));
      }
    }
  }
  if !http && !socks5 {
    return wrong(format!("{what}: it needs at least one protocol"));
  }
  let tokens = proxy
    .tokens
    .map(|name| known(&what, "tokens", &name, &names.tokens));
  let sign_in = ProxySignIn {
    passwords: proxy.passwords.map(PathBuf::from),
    tokens: tokens.transpose()?,
    certificates: proxy.client_certificates,
  };
  if transparent.is_some() && (sign_in.is_needed() || socks5) {
    return wrong(format!(
      "{what}: with transparent, clients don't know that it is there, so they can't sign in or \
       speak SOCKS5"
    ));
  }
  if socks5 && !http && sign_in.is_needed() && sign_in.passwords.is_none() {
    return wrong(format!("{what}: SOCKS5 only knows passwords"));
  }
  let clients = networks(&what, "clients", &proxy.clients)?;
  if clients.is_empty() {
    return wrong(format!(
      "{what}: clients says who may use it, for example [\"10.0.0.0/8\"]"
    ));
  }
  if !sign_in.is_needed() && clients.iter().any(Network::is_everything) {
    return wrong(format!(
      "{what}: a proxy for the whole internet is soon abused, so it needs passwords, tokens or \
       client_certificates, or fewer clients"
    ));
  }
  if proxy.allow.is_empty() {
    return wrong(format!("{what}: without allow, it lets nobody go anywhere"));
  }
  let next = proxy.next.map(|next| check_next(&what, next)).transpose()?;
  let mut allow = Vec::new();
  for (number, one) in proxy.allow.into_iter().enumerate() {
    let place = format!("{what}: allow {}", number + 1);
    let one = check_allow(&place, one)?;
    if !one.users.is_empty() && !sign_in.is_needed() {
      return wrong(format!("{place}: users need a way to sign in"));
    }
    if one.udp && transparent.is_some() {
      return wrong(format!("{place}: transparent only works with TCP"));
    }
    if one.udp && !http {
      return wrong(format!("{place}: udp needs the protocol http"));
    }
    if one.udp && next.is_some() && !one.direct {
      return wrong(format!(
        "{place}: the next proxy only gets TCP, so udp needs direct = true"
      ));
    }
    if one.direct && next.is_none() {
      return wrong(format!("{place}: direct needs a next proxy to go around"));
    }
    allow.push(one);
  }
  let rules = names.rules(&what, &proxy.policies, proxy.rules)?;
  for rule in &rules {
    check_rule(rule, names)?;
  }
  let source = check_source(&what, proxy.source)?;
  if source == Source::Client {
    return wrong(format!("{what}: source is an address of this computer"));
  }
  let limit = |name: &str| format!("{what}: {name}");
  Ok(ForwardProxy {
    listen: check_listen(&what, &proxy.listen.0)?,
    enabled: proxy.enabled,
    http,
    socks5,
    transparent,
    clients,
    sign_in,
    allow,
    rules,
    source,
    next,
    connections: proxy
      .connections
      .map(|most| count(&limit("connections"), most))
      .transpose()?,
    connections_per_second: proxy
      .connections_per_second
      .map(|most| above_zero(&limit("connections_per_second"), most))
      .transpose()?,
    connections_per_client: count(
      &limit("connections_per_client"),
      proxy.connections_per_client,
    )?,
    idle: seconds(&limit("idle_seconds"), proxy.idle_seconds)?,
    udp_idle: seconds(&limit("udp_idle_seconds"), proxy.udp_idle_seconds)?,
    name,
  })
}

fn networks(what: &str, name: &str, texts: &[String]) -> Result<Vec<Network>> {
  let read = |text: &String| match Network::parse(text) {
    Some(network) => Ok(network),
    None => wrong(format!(
      "{what}: {name}: {text:?} is not a network, write for example 10.0.0.0/8"
    )),
  };
  texts.iter().map(read).collect()
}

fn check_allow(place: &str, written: file::Allow) -> Result<Allow> {
  let mut allow = Allow {
    clients: networks(place, "clients", &written.clients)?,
    users: written.users,
    private: networks(place, "private", &written.private)?,
    udp: written.udp,
    direct: written.direct,
    ..Allow::default()
  };
  if allow.private.iter().any(Network::is_everything) {
    return wrong(format!(
      "{place}: private names the networks to open, not all of them"
    ));
  }
  for text in &written.to.0 {
    if text == "*" {
      allow.any_name = true;
    } else if let Some(network) = Network::parse(text) {
      if network.is_private() && !allow.private.iter().any(|one| one.covers(&network)) {
        return wrong(format!(
          "{place}: {text} isn't on the internet, so it has to be in private too"
        ));
      }
      allow.networks.push(network);
    } else if let Some(host) = check_host(text).filter(|_| !text.contains('[')) {
      allow.names.push(host);
    } else {
      return wrong(format!(
        "{place}: to has names such as example.com and *.example.com, networks such as \
         192.0.2.0/24, or * for every name, not {text:?}"
      ));
    }
  }
  if written.to.0.is_empty() {
    return wrong(format!("{place}: to needs at least one destination"));
  }
  for port in written.ports {
    let range = match &port {
      file::Port::One(port) => Some((*port, *port)),
      file::Port::Range(text) => read_range(text)
        .and_then(|(from, to)| Some((u16::try_from(from).ok()?, u16::try_from(to).ok()?))),
    };
    match range.filter(|(from, _)| *from > 0) {
      Some(range) => allow.ports.push(range),
      None => {
        return wrong(format!(
          "{place}: a port is a number such as 443, or a range such as \"8000-8080\""
        ));
      }
    }
  }
  if allow.ports.is_empty() {
    return wrong(format!("{place}: ports needs at least one"));
  }
  Ok(allow)
}

fn check_next(what: &str, next: file::NextProxy) -> Result<NextProxy> {
  let address = next.address.parse::<Authority>().ok();
  let is_whole = |one: &Authority| one.port_u16().is_some() && !next.address.contains('@');
  let Some(address) = address.filter(is_whole) else {
    return wrong(format!(
      "{what}: next: address is a host with a port, for example proxy.example.com:3128"
    ));
  };
  let sign_in = match (next.user, next.password_file) {
    (None, None) => None,
    (Some(user), Some(file)) if !user.contains(':') => Some((user, file.into())),
    _ => {
      return wrong(format!(
        "{what}: next: write user, without a colon, and password_file"
      ));
    }
  };
  let tls = next
    .tls
    .map(|tls| check_pool_tls(&format!("{what}: next"), tls));
  Ok(NextProxy {
    address,
    tls: tls.transpose()?,
    sign_in,
  })
}

fn check_rule(rule: &Rule, names: &Names) -> Result<()> {
  let place = &rule.place;
  if rule.moment != Moment::Request {
    return wrong(format!(
      "{place}: a rule for a forward proxy runs before anything was sent"
    ));
  }
  let only_http = |what: &'static str, name: &Name| {
    if names
      .not_for_forward_proxies
      .contains(&(what, name.clone()))
    {
      return wrong(format!(
        "{place}: {what} {name} looks at something that a forward proxy doesn't have"
      ));
    }
    Ok(())
  };
  for field in rule.when.iter().flat_map(|when| when.fields()) {
    match field {
      Field::Table(name) => only_http("table", name)?,
      Field::Split(name) => only_http("split", name)?,
      Field::Counter(name) => only_http("counter", name)?,
      field if field.is_for_forward_proxies() => {}
      field => {
        return wrong(format!("{place}: a forward proxy has no {}", field.name()));
      }
    }
  }
  for action in &rule.actions {
    match action {
      Action::Limit(name) => only_http("limiter", name)?,
      Action::Count(name) => only_http("counter", name)?,
      Action::Refuse => {}
      _ => {
        return wrong(format!(
          "{place}: a forward proxy only knows limit, count and refuse"
        ));
      }
    }
  }
  Ok(())
}

/// Whether the addresses of forward proxies can do what they need. `others` are those of virtual
/// servers and streams.
pub fn check_places(
  proxies: &[ForwardProxy],
  others: &HashSet<SocketAddr>,
  listeners: &[Listener],
) -> Result<()> {
  let mut taken = HashSet::new();
  for proxy in proxies.iter().filter(|proxy| proxy.enabled) {
    let what = format!("forward proxy {}", proxy.name);
    for listen in &proxy.listen {
      if others.contains(listen) || !taken.insert(*listen) {
        return wrong(format!("{what}: {listen} is already taken"));
      }
      let mut listeners = listeners.iter();
      let tls = listeners.find(|one| one.address == *listen);
      let tls = tls.and_then(|listener| listener.tls.as_ref());
      if tls.is_some() && (proxy.socks5 || proxy.transparent.is_some()) {
        return wrong(format!(
          "{what}: {listen} has tls, which SOCKS5 and transparent don't know"
        ));
      }
      let certificates = tls.and_then(|tls| tls.client_certificates.as_ref());
      if proxy.sign_in.certificates && !certificates.is_some_and(|one| one.verify) {
        return wrong(format!(
          "{what}: client_certificates needs a listener for {listen} with tls that verifies them"
        ));
      }
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use crate::Config;

  const GOOD: &str = r#"
    [[limiters]]
    name = "each"
    by = "${client} ${host}"
    concurrent = 10
    [[forward_proxies]]
    name = "out"
    listen = "127.0.0.1:18473"
    protocols = ["http", "socks5"]
    clients = ["10.0.0.0/8"]
    passwords = "users"
    source = "192.0.2.7"
    rules = [{ when = "host ~ \"x\" && user != \"ann\"", refuse = true }, { limit = "each" }]
    [[forward_proxies.allow]]
    to = ["crates.io", "*.crates.io", "192.0.2.0/24", "1.0.0.0/8"]
    ports = [443, "8000-8080"]
    users = ["ann"]
    private = ["192.0.2.0/24"]
    udp = true
  "#;

  #[test]
  fn reads_every_option() {
    let config = Config::parse(GOOD).expect("a good config");
    let proxy = config.forward_proxies.first().expect("one");
    assert!(proxy.http && proxy.socks5);
    let allow = proxy.allow.first().expect("one");
    assert_eq!(allow.ports, [(443, 443), (8000, 8080)]);
    assert_eq!((allow.names.len(), allow.networks.len()), (2, 2));
    assert_eq!(config.listeners.len(), 1);
    let usual = GOOD.replace("ports = [443, \"8000-8080\"]", "");
    let config = Config::parse(&usual).expect("a good config");
    let allow = config.forward_proxies.first().map(|proxy| &proxy.allow);
    let ports = allow.and_then(|allow| allow.first()).map(|one| &one.ports);
    assert_eq!(ports, Some(&vec![(80, 80), (443, 443)]));
  }

  #[test]
  fn refuses_what_would_be_open_or_can_not_work() {
    for (from, to, words) in [
      ("\"10.0.0.0/8\"", "", "clients says who"),
      ("clients = [\"10.0.0.0/8\"]", "", "missing field `clients`"),
      (
        "[\"10.0.0.0/8\"]\n    passwords = \"users\"",
        "[\"0.0.0.0/0\"]",
        "soon abused",
      ),
      ("passwords = \"users\"", "", "users need a way"),
      ("private = [\"192.0.2.0/24\"]", "", "has to be in private"),
      (
        "private = [\"192.0.2.0/24\"]",
        "private = [\"0.0.0.0/0\"]",
        "not all of them",
      ),
      ("\"crates.io\"", "\"https://crates.io\"", "to has names"),
      ("\"crates.io\"", "\"[::1]\"", "to has names"),
      ("[443, \"8000-8080\"]", "[0]", "a port is"),
      ("[443, \"8000-8080\"]", "[\"9-8\"]", "a port is"),
      ("[443, \"8000-8080\"]", "[]", "ports needs"),
      ("\"socks5\"]", "\"gopher\"]", "http and socks5"),
      ("{ limit = \"each\" }", "{ pool = \"p\" }", "no pool named"),
      (
        "{ limit = \"each\" }",
        "{ headers = { remove = [\"a\"] } }",
        "only knows limit",
      ),
      ("host ~", "path ~", "has no path"),
      ("${client} ${host}", "${client} ${path}", "doesn't have"),
      (
        "source = \"192.0.2.7\"",
        "source = \"client\"",
        "source is an address",
      ),
      (
        "source = \"192.0.2.7\"",
        "tokens = \"t\"",
        "no tokens named t",
      ),
      (
        "source = \"192.0.2.7\"",
        "client_certificates = true",
        "needs a listener",
      ),
      (
        "source = \"192.0.2.7\"",
        "transparent = \"redirect\"",
        "don't know that it is there",
      ),
      (
        "source = \"192.0.2.7\"",
        "next = { address = \"a:1\" }",
        "udp needs direct",
      ),
      (
        "source = \"192.0.2.7\"",
        "next = { address = \"a\" }",
        "a host with a port",
      ),
      ("udp = true", "direct = true", "needs a next proxy"),
    ] {
      assert!(GOOD.contains(from), "{from}");
      let error = Config::parse(&GOOD.replace(from, to)).expect_err(words);
      let error = error.to_string();
      assert!(error.contains(words), "{error:?} doesn't say {words:?}");
    }
  }

  #[test]
  fn shares_its_address_with_nobody() {
    let stream = r#"
      [[streams]]
      name = "s"
      listen = "127.0.0.1:18473"
      rules = [{ refuse = true }]
    "#;
    let error = Config::parse(&format!("{GOOD}{stream}")).expect_err("a clash");
    assert!(error.to_string().contains("already taken"), "{error}");
  }

  #[test]
  fn a_stream_still_can_not_use_the_host() {
    let stream = r#"
      [[streams]]
      name = "s"
      listen = "127.0.0.1:18474"
      rules = [{ limit = "each" }, { refuse = true }]
    "#;
    let error = Config::parse(&format!("{GOOD}{stream}")).expect_err("no host");
    assert!(error.to_string().contains("limiter each"), "{error}");
  }
}
