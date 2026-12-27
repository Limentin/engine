//! DNS: which questions the gateway answers itself, where it asks for the rest, and the sites that
//! its own names lead to.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use limentin_base::Name;
use limentin_expression::{Condition, Field, Moment, Network, is_public};

use crate::check::{
  Result, above_zero, check_alpn, check_listen, check_name, count, seconds, wrong,
};
use crate::check_rule::Names;
use crate::{
  Action, AnswerBody, Cluster, Datagrams, Members, Pool, Protocol, Rule, Stream, file_dns as file,
};

/// Without a limit, one question could send its client through everything.
const MOST_ANSWERS: u32 = 8;

/// Addresses for DNS. Each has a [`Stream`] with the same name for UDP and for TCP, or for TLS.
#[derive(Clone, Debug, PartialEq)]
pub struct Dns {
  pub name: Name,
  pub listen: Vec<SocketAddr>,
  pub enabled: bool,
  /// Names of `Config::dns_zones`.
  pub zones: Vec<String>,
  /// The DNS servers that know the rest.
  pub pool: Option<Name>,
  /// Who may ask for the rest. Without it, everybody who isn't on the internet.
  pub clients: Option<Vec<Network>>,
  pub cache: DnsCache,
  /// To one network, over UDP. Its address may be a lie, so that somebody else gets the answers.
  pub same_answers: Option<u32>,
  /// How long to wait for one server.
  pub answer_timeout: Duration,
}

impl Dns {
  /// Whether this client gets answers that aren't about our own zones.
  #[must_use]
  pub fn is_for(&self, client: IpAddr) -> bool {
    match &self.clients {
      Some(networks) => networks.iter().any(|network| network.contains(client)),
      None => !is_public(client),
    }
  }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsCache {
  /// In bytes. 0: no cache.
  pub memory: usize,
  pub least: Duration,
  pub most: Duration,
  /// How long an old answer may still be given when no server has a new one.
  pub stale: Duration,
}

/// Names that the gateway knows by itself. All names in here are lowercase and end without a dot.
#[derive(Clone, Debug)]
pub struct DnsZone {
  pub name: String,
  /// Empty if the records say it.
  pub name_servers: Vec<String>,
  pub contact: Option<String>,
  /// How long others keep a record that says nothing else.
  pub seconds: u32,
  pub file: Option<PathBuf>,
  /// In the format of a zone file.
  pub records: Option<String>,
  pub names: Vec<DnsName>,
}

/// A name that leads to one of several sites.
#[derive(Clone, Debug)]
pub struct DnsName {
  pub name: String,
  /// At least one.
  pub sites: Vec<DnsSite>,
  /// How long others keep the answer.
  pub seconds: u32,
  /// What the sites speak, such as `h3`. Browsers learn it before they connect.
  pub https: Vec<String>,
  /// How many sites one answer has at most.
  pub answers: usize,
  /// Whether a client always gets the same site while it is up.
  pub stay: bool,
}

#[derive(Clone, Debug)]
pub struct DnsSite {
  /// One of `Config::sites`.
  pub site: Name,
  /// For whom it comes first.
  pub when: Option<Condition>,
  pub weight: u32,
  /// Sites of group 0 come first.
  pub group: u32,
}

/// A place where the services run, such as a data center.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Site {
  pub name: Name,
  /// At least one.
  pub addresses: Vec<IpAddr>,
  /// It is up while each of them has a server.
  pub pools: Vec<Name>,
  /// Those who are there and say whether it is up. Without them, this gateway looks itself.
  pub gateways: Vec<Name>,
  pub enabled: bool,
}

/// What a rule answers by itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DnsAnswer {
  Addresses(Vec<IpAddr>),
  /// Such as `NXDOMAIN`.
  Code(DnsCode),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsCode {
  NoError,
  ServFail,
  NxDomain,
  Refused,
}

impl DnsAnswer {
  /// Reads the text of an `answer`: addresses with spaces between them, or a code.
  #[must_use]
  pub fn read(text: &str) -> Option<Self> {
    let code = match text.trim() {
      "" => return None,
      "NOERROR" => DnsCode::NoError,
      "SERVFAIL" => DnsCode::ServFail,
      "NXDOMAIN" => DnsCode::NxDomain,
      "REFUSED" => DnsCode::Refused,
      text => {
        let addresses = text.split_whitespace().map(str::parse);
        let addresses: Vec<IpAddr> = addresses.collect::<std::result::Result<_, _>>().ok()?;
        return Some(Self::Addresses(addresses));
      }
    };
    Some(Self::Code(code))
  }
}

/// A name of DNS without the dot at its end, in small letters.
fn check_domain(what: &str, text: &str) -> Result<String> {
  let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
  let is_label = |(number, label): (usize, &str)| {
    let letters = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    let is_star = number == 0 && label == "*";
    (1..=63).contains(&label.len()) && (is_star || label.chars().all(letters))
  };
  if name.len() > 253 || !name.split('.').enumerate().all(is_label) {
    return wrong(format!("{what}: {text:?} is no name for DNS"));
  }
  Ok(name)
}

pub fn check_dns(dns: file::Dns, zones: &[DnsZone], known: &Names) -> Result<(Dns, Vec<Rule>)> {
  let name = check_name("dns", &dns.name)?;
  let what = format!("dns {name}");
  let limit = |name: &str| format!("{what}: {name}");
  let all = || zones.iter().map(|zone| zone.name.clone()).collect();
  let own = match dns.zones {
    None => all(),
    Some(names) => {
      let mut own = Vec::new();
      for text in &names {
        let zone = check_domain(&what, text)?;
        if zones.iter().all(|other| other.name != zone) {
          return wrong(format!(
            "{what}: there is no entry of dns_zones named {text}"
          ));
        }
        own.push(zone);
      }
      own
    }
  };
  let pool = dns.pool.as_deref().map(|pool| check_name("pool", pool));
  let pool = pool.transpose()?;
  if let Some(pool) = pool.as_ref().filter(|pool| !known.pools.contains(*pool)) {
    return wrong(format!("{what}: there is no pool named {pool}"));
  }
  if pool.is_none() && own.is_empty() {
    return wrong(format!(
      "{what}: it needs a pool of DNS servers to ask, or a zone to answer for"
    ));
  }
  let networks = |texts: Vec<String>| {
    let read = |text: &String| match Network::parse(text) {
      Some(network) => Ok(network),
      None => wrong(format!(
        "{what}: clients: {text:?} is not a network, write for example 10.0.0.0/8"
      )),
    };
    texts.iter().map(read).collect::<Result<Vec<_>>>()
  };
  let rules = known.rules(&what, &dns.policies, dns.rules)?;
  for rule in &rules {
    check_dns_rule(rule, known)?;
  }
  let cache = dns.cache;
  if cache.least_seconds > cache.most_seconds {
    return wrong(format!(
      "{what}: cache: least_seconds is above most_seconds"
    ));
  }
  let time = |seconds: u32| Duration::from_secs(u64::from(seconds));
  let memory = usize::try_from(cache.memory_mb).ok();
  let memory = memory.and_then(|mb| mb.checked_mul(1024 * 1024));
  let dns = Dns {
    listen: match &dns.listen {
      Some(listen) => check_listen(&what, &listen.0)?,
      None => Vec::new(),
    },
    enabled: dns.enabled,
    zones: own,
    pool,
    clients: dns.clients.map(networks).transpose()?,
    cache: DnsCache {
      memory: memory.unwrap_or(usize::MAX),
      least: time(cache.least_seconds),
      most: time(cache.most_seconds),
      stale: time(cache.stale_seconds),
    },
    same_answers: Some(dns.same_answers_per_second).filter(|most| *most > 0),
    answer_timeout: Duration::from_millis(u64::from(above_zero(
      &limit("answer_timeout_ms"),
      dns.answer_timeout_ms,
    )?)),
    name,
  };
  Ok((dns, rules))
}

/// The streams behind it. An address where a listener has TLS gets no UDP, because that is where
/// DNS over TLS is.
pub fn streams_of(
  dns: &Dns,
  rules: &[Rule],
  idle_seconds: u32,
  connections: Option<u32>,
  tls: &HashSet<SocketAddr>,
) -> Result<Vec<Stream>> {
  let what = format!("dns {}", dns.name);
  let connections = connections
    .map(|most| count(&format!("{what}: connections"), most))
    .transpose()?;
  let idle = seconds(&format!("{what}: idle_seconds"), idle_seconds)?;
  let (with_tls, without): (Vec<_>, Vec<_>) =
    dns.listen.iter().partition(|listen| tls.contains(listen));
  let stream = |protocol, listen: &[SocketAddr], alpn: &[&str]| Stream {
    name: dns.name.clone(),
    protocol,
    listen: listen.to_vec(),
    enabled: dns.enabled,
    hosts: Vec::new(),
    pass_tls: false,
    start_tls: None,
    alpn: alpn.iter().map(|&one| one.to_owned()).collect(),
    pool: dns.pool.clone(),
    rules: rules.to_vec(),
    keep_port: false,
    idle,
    connections,
    connections_per_second: None,
    datagrams: Datagrams {
      answers: Some(1),
      answer_timeout: dns.answer_timeout,
    },
    dns: true,
  };
  if dns.listen.is_empty() {
    // For the questions that a route hands over.
    return Ok(vec![stream(Protocol::Tcp, &[], &[])]);
  }
  let all = [
    stream(Protocol::Udp, &without, &[]),
    stream(Protocol::Tcp, &without, &[]),
    stream(Protocol::Tcp, &with_tls, &["dot"]),
  ];
  Ok(
    all
      .into_iter()
      .filter(|stream| !stream.listen.is_empty())
      .collect(),
  )
}

fn check_field(place: &str, field: &Field, known: &Names) -> Result<()> {
  let is_missing = |what: &'static str, name: &Name| {
    let lacking = known.not_for_dns.contains(&(what, name.clone()));
    lacking.then(|| format!("{what} {name} looks at something that"))
  };
  let missing = match field {
    Field::Table(name) => is_missing("table", name),
    Field::Split(name) => is_missing("split", name),
    Field::Counter(name) => is_missing("counter", name),
    field => (!field.is_for_dns()).then(|| format!("{} is something that", field.name())),
  };
  match missing {
    Some(what) => wrong(format!("{place}: {what} a DNS question doesn't have")),
    None => Ok(()),
  }
}

fn check_dns_rule(rule: &Rule, known: &Names) -> Result<()> {
  let place = &rule.place;
  if rule.moment != Moment::Request {
    return wrong(format!("{place}: a rule for DNS runs before the answer"));
  }
  for field in rule.when.iter().flat_map(|when| when.fields()) {
    check_field(place, field, known)?;
  }
  for action in &rule.actions {
    let named = match action {
      Action::Limit(name) => ("limiter", name),
      Action::Count(name) => ("counter", name),
      Action::Pool(_) | Action::Refuse => continue,
      Action::Answer(answer) => {
        let AnswerBody::Text(text) = &answer.body else {
          return wrong(format!("{place}: an answer to a DNS question has a text"));
        };
        for field in text.fields() {
          check_field(place, field, known)?;
        }
        let fixed = text.as_fixed();
        if fixed.is_some_and(|fixed| DnsAnswer::read(fixed).is_none()) {
          return wrong(format!(
            "{place}: the text of an answer is one or more addresses, or NXDOMAIN, NOERROR, \
             REFUSED or SERVFAIL"
          ));
        }
        continue;
      }
      _ => {
        return wrong(format!(
          "{place}: DNS only knows limit, count, pool, answer and refuse"
        ));
      }
    };
    if known.not_for_dns.contains(&(named.0, named.1.clone())) {
      return wrong(format!(
        "{place}: {} {} looks at something that a DNS question doesn't have",
        named.0, named.1
      ));
    }
  }
  Ok(())
}

pub fn check_sites(all: Vec<file::Site>, known: &Names) -> Result<Vec<Site>> {
  let mut sites: Vec<Site> = Vec::new();
  for site in all {
    let name = check_name("site", &site.name)?;
    let what = format!("site {name}");
    if sites.iter().any(|other| other.name == name) {
      return wrong(format!("two sites are named {name}"));
    }
    let mut addresses = Vec::new();
    for text in &site.addresses {
      let Ok(address) = text.parse::<IpAddr>() else {
        return wrong(format!(
          "{what}: {text:?} is no address such as 203.0.113.10"
        ));
      };
      addresses.push(address);
    }
    if addresses.is_empty() {
      return wrong(format!("{what}: it needs at least one address"));
    }
    let names = |kind: &str, texts: &[String]| {
      let names = texts.iter().map(|text| check_name(kind, text));
      names.collect::<Result<Vec<_>>>()
    };
    let pools = names("pool", &site.pools)?;
    if let Some(pool) = pools.iter().find(|pool| !known.pools.contains(*pool)) {
      return wrong(format!("{what}: there is no pool named {pool}"));
    }
    sites.push(Site {
      addresses,
      pools,
      gateways: names("gateway", &site.gateways)?,
      enabled: site.enabled,
      name,
    });
  }
  Ok(sites)
}

/// Whether somebody can speak for each site.
pub fn check_gateways(sites: &[Site], cluster: Option<&Cluster>) -> Result<()> {
  for site in sites.iter().filter(|site| !site.gateways.is_empty()) {
    let what = format!("site {}", site.name);
    let Some(cluster) = cluster else {
      return wrong(format!(
        "{what}: gateways only know of each other with [cluster]"
      ));
    };
    if let Members::Listed(members) = &cluster.members {
      let is_member = |name: &&Name| members.iter().any(|(member, _)| member == *name);
      if let Some(name) = site.gateways.iter().find(|name| !is_member(name)) {
        return wrong(format!("{what}: {name} is no member of the cluster"));
      }
    }
  }
  Ok(())
}

pub fn check_zones(all: Vec<file::DnsZone>, sites: &[Site], known: &Names) -> Result<Vec<DnsZone>> {
  let mut zones: Vec<DnsZone> = Vec::new();
  for zone in all {
    let name = check_domain("dns_zones", &zone.name)?;
    let what = format!("dns zone {name}");
    if zones.iter().any(|other| other.name == name) {
      return wrong(format!("two entries of dns_zones are named {name}"));
    }
    if zone.file.is_none() && zone.name_servers.is_empty() {
      return wrong(format!(
        "{what}: it needs name_servers, or a file that has them"
      ));
    }
    let servers = zone.name_servers.iter();
    let servers = servers.map(|text| check_domain(&format!("{what}: name_servers"), text));
    if let Some(contact) = &zone.contact {
      let parts = contact.split_once('@');
      let is_good =
        parts.is_some_and(|(user, _)| (1..=63).contains(&user.len()) && user.is_ascii());
      if !is_good {
        return wrong(format!("{what}: contact is a mail address"));
      }
      check_domain(
        &format!("{what}: contact"),
        parts.map_or("", |(_, host)| host),
      )?;
    }
    let mut names: Vec<DnsName> = Vec::new();
    for one in zone.names {
      let one = check_dns_name(&what, &name, one, sites, known)?;
      if names.iter().any(|other| other.name == one.name) {
        return wrong(format!("{what}: {} is there twice", one.name));
      }
      names.push(one);
    }
    zones.push(DnsZone {
      name_servers: servers.collect::<Result<_>>()?,
      contact: zone.contact,
      seconds: zone.seconds,
      file: zone.file.map(PathBuf::from),
      records: zone.records,
      names,
      name,
    });
  }
  Ok(zones)
}

/// `www` and `www.example.com` are the same in the zone `example.com`, and `@` is the zone itself.
fn check_dns_name(
  what: &str,
  zone: &str,
  one: file::DnsName,
  sites: &[Site],
  known: &Names,
) -> Result<DnsName> {
  let name = match one.name.as_str() {
    "@" => zone.to_owned(),
    text => {
      let name = check_domain(what, text)?;
      let before = name.strip_suffix(zone);
      if name == zone || before.is_some_and(|before| before.ends_with('.')) {
        name
      } else {
        check_domain(what, &format!("{name}.{zone}"))?
      }
    }
  };
  let place = format!("{what}: {name}");
  let mut chosen = Vec::new();
  for site in one.sites {
    let site = match site {
      crate::file::TextOr::Table(site) => site,
      crate::file::TextOr::Text(site) => file::DnsSite {
        site,
        when: None,
        weight: 1,
        group: 0,
      },
    };
    let found = sites.iter().find(|other| other.name.as_str() == site.site);
    let Some(found) = found else {
      return wrong(format!("{place}: there is no site named {}", site.site));
    };
    let when = match &site.when {
      None => None,
      Some(text) => {
        let when = Condition::parse(text).or_else(|error| wrong(format!("{place}: {error}")))?;
        for field in when.fields() {
          check_field(&place, field, known)?;
        }
        if known.moment(when.fields()) != Moment::Request {
          return wrong(format!("{place}: {text:?} is not known before the answer"));
        }
        Some(when)
      }
    };
    chosen.push(DnsSite {
      site: found.name.clone(),
      when,
      weight: above_zero(&format!("{place}: weight"), site.weight)?,
      group: site.group,
    });
  }
  if chosen.is_empty() {
    return wrong(format!("{place}: it needs at least one site"));
  }
  if one.answers > MOST_ANSWERS {
    return wrong(format!("{place}: answers is at most {MOST_ANSWERS}"));
  }
  Ok(DnsName {
    sites: chosen,
    seconds: one.seconds,
    https: check_alpn(&place, one.https)?,
    answers: count(&format!("{place}: answers"), one.answers)?,
    stay: one.stay,
    name,
  })
}

/// Whether DNS servers can be asked the way it is written.
pub fn check_dns_pools(streams: &[Stream], pools: &[Pool]) -> Result<()> {
  for stream in streams.iter().filter(|stream| stream.dns) {
    let chosen = stream.rules.iter().flat_map(|rule| &rule.actions);
    let chosen = chosen.filter_map(|action| match action {
      Action::Pool(pool) => Some(pool),
      _ => None,
    });
    for name in stream.pool.iter().chain(chosen) {
      let pool = pools.iter().find(|pool| pool.name == *name);
      if pool.is_some_and(|pool| pool.send_proxy_protocol.is_some()) {
        return wrong(format!(
          "dns {}: pool {name} has send_proxy_protocol, which isn't for DNS",
          stream.name
        ));
      }
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::Config;

  const GOOD: &str = r#"
    [cluster]
    secret_file = "/etc/secret"
    members = [{ name = "paris-1", address = "10.0.0.1:7946" }]

    [[dns]]
    name = "public"
    listen = ["127.0.0.1:53", "127.0.0.1:853"]
    pool = "resolvers"
    rules = [
      { when = "table.blocked == 'yes'", answer = { text = "NXDOMAIN" } },
      { when = "dns.type == 'ANY'", refuse = true },
    ]
    [[dns_zones]]
    name = "Example.com."
    name_servers = ["ns1.example.com"]
    contact = "dns.team@example.com"
    [[dns_zones.names]]
    name = "www"
    sites = ["paris", { site = "london", when = "table.places == 'uk'", weight = 3, group = 1 }]
    https = ["h3", "h2"]
    [[dns_zones.names]]
    name = "@"
    sites = ["paris"]

    [[sites]]
    name = "paris"
    addresses = ["203.0.113.10", "2001:db8::10"]
    pools = ["resolvers"]
    gateways = ["paris-1"]
    [[sites]]
    name = "london"
    addresses = ["198.51.100.10"]

    [[tables]]
    name = "blocked"
    by = "${dns.name}"
    entries = { "bad.test" = "yes" }
    [[tables]]
    name = "places"
    by = "${dns.client}"
    entries = { "192.0.2.0/24" = "uk" }

    [[certificates]]
    name = "a"
    certificate = "a.pem"
    key = "a.key"
    [[listeners]]
    address = "127.0.0.1:853"
    tls = { certificates = ["a"] }
    [[pools]]
    name = "resolvers"
    servers = ["10.0.4.1:53"]
    health = { dns = "example.com" }
  "#;

  #[test]
  fn each_address_gets_udp_and_tcp_or_tls() {
    let config = Config::parse_for(GOOD, "paris-1").unwrap_or_else(|error| panic!("{error}"));
    let all = config.streams.iter();
    let all: Vec<_> = all
      .map(|stream| (stream.protocol, stream.listen.clone(), stream.alpn.clone()))
      .collect();
    let at = |port| vec![SocketAddr::from(([127, 0, 0, 1], port))];
    assert_eq!(
      all,
      [
        (Protocol::Udp, at(53), vec![]),
        (Protocol::Tcp, at(53), vec![]),
        (Protocol::Tcp, at(853), vec!["dot".to_owned()]),
      ]
    );
    let names: Vec<_> = config
      .dns_zones
      .iter()
      .flat_map(|zone| &zone.names)
      .collect();
    let [www, zone] = names.as_slice() else {
      panic!("not two");
    };
    assert_eq!((www.name.as_str(), www.seconds), ("www.example.com", 30));
    assert_eq!(zone.name, "example.com");
  }

  #[test]
  fn only_neighbours_may_ask_for_the_rest_unless_it_says_so() {
    let config = Config::parse_for(GOOD, "paris-1").expect("a config");
    let dns = config.dns.first().expect("one").clone();
    let is_for = |dns: &Dns, text: &str| dns.is_for(text.parse().expect("an address"));
    for near in ["127.0.0.1", "10.1.2.3", "fd00::1", "::ffff:192.168.1.1"] {
      assert!(is_for(&dns, near), "{near}");
    }
    assert!(!is_for(&dns, "8.8.8.8"));
    let own = Dns {
      clients: Network::parse("8.8.8.0/24").map(|one| vec![one]),
      ..dns
    };
    assert!(is_for(&own, "8.8.8.8"));
    assert!(!is_for(&own, "10.1.2.3"));
  }

  #[test]
  fn refuses_what_cannot_work() {
    let cases = [
      (
        "pool = \"resolvers\"\n    rules",
        "pool = \"x\"\n    rules",
        "no pool named x",
      ),
      (
        "text = \"NXDOMAIN\"",
        "text = \"gone\"",
        "the text of an answer",
      ),
      (
        "dns.type == 'ANY'",
        "path == '/'",
        "path is something that a DNS",
      ),
      (
        "by = \"${dns.name}\"",
        "by = \"${host}\"",
        "table blocked looks at",
      ),
      ("refuse = true", "rewrite = \"/\"", "DNS only knows"),
      (
        "name_servers = [\"ns1.example.com\"]",
        "",
        "needs name_servers",
      ),
      ("ns1.example.com", "ns1..com", "no name for DNS"),
      ("dns.team@example.com", "dns.example.com", "a mail address"),
      (
        "sites = [\"paris\", {",
        "sites = [\"rome\", {",
        "no site named rome",
      ),
      (
        "name = \"@\"",
        "name = \"www.example.com\"",
        "is there twice",
      ),
      ("weight = 3", "weight = 0", "above 0"),
      ("203.0.113.10", "paris.test", "no address such as"),
      (
        "pools = [\"resolvers\"]",
        "pools = [\"x\"]",
        "no pool named x",
      ),
      (
        "gateways = [\"paris-1\"]",
        "gateways = [\"rome\"]",
        "no member",
      ),
      ("name = \"london\"", "name = \"paris\"", "two sites"),
      (
        "health = { dns = \"example.com\" }",
        "send_proxy_protocol = \"v2\"",
        "isn't for DNS",
      ),
      (
        "health = { dns = \"example.com\" }",
        "health = {}",
        "needs TCP",
      ),
      (
        "name = \"public\"",
        "name = \"public\"\nzones = [\"x\"]",
        "named x",
      ),
    ];
    for (from, to, words) in cases {
      assert!(GOOD.contains(from), "{from:?} is not in the good config");
      let Err(error) = Config::parse_for(&GOOD.replacen(from, to, 1), "paris-1") else {
        panic!("{to:?} is not refused");
      };
      let error = error.to_string();
      assert!(error.contains(words), "{error:?} doesn't say {words:?}");
    }
  }

  #[test]
  fn the_answer_of_a_rule_is_addresses_or_a_code() {
    let addresses = vec![
      "10.0.0.1".parse().expect("one"),
      "::1".parse().expect("one"),
    ];
    assert_eq!(
      DnsAnswer::read(" 10.0.0.1  ::1"),
      Some(DnsAnswer::Addresses(addresses))
    );
    assert_eq!(
      DnsAnswer::read("REFUSED"),
      Some(DnsAnswer::Code(DnsCode::Refused))
    );
    for wrong in ["", " ", "nxdomain", "10.0.0.1, 10.0.0.2", "10.0.0.256"] {
      assert_eq!(DnsAnswer::read(wrong), None, "{wrong:?}");
    }
  }
}
