//! The names that the gateway knows by itself.

use std::borrow::Cow;
use std::collections::HashMap;
use std::str::FromStr;

use domain::base::iana::{Class, Rcode};
use domain::base::name::ToName;
use domain::base::rdata::ComposeRecordData;
use domain::base::{Name, Rtype};
use domain::zonefile::inplace::{Entry, Zonefile};
use limentin_config::{DnsZone, Site};

use crate::answer::{Line, NOT_ALL, Reply};
use crate::choose::{Choice, Now};
use crate::question::{Asked, text_of};

/// Of aliases that lead to each other.
const MOST_ALIASES: usize = 8;
/// How long resolvers keep an answer that says "there is no such thing".
const NOTHING: u32 = 300;

#[derive(Debug)]
pub struct Zone {
  /// In the format of DNS and in small letters, like all names here.
  pub name: Vec<u8>,
  /// With an entry for every name between a name and the zone, even if it has no records.
  nodes: HashMap<Vec<u8>, Node>,
}

#[derive(Debug, Default)]
struct Node {
  sets: Vec<Set>,
  choice: Option<Choice>,
}

/// All records of one kind for a name.
#[derive(Debug)]
struct Set {
  rtype: Rtype,
  seconds: u32,
  data: Vec<Vec<u8>>,
}

impl Node {
  fn set(&self, rtype: Rtype) -> Option<&Set> {
    self.sets.iter().find(|set| set.rtype == rtype)
  }

  fn add(&mut self, rtype: Rtype, seconds: u32, data: Vec<u8>) {
    let mut sets = self.sets.iter_mut();
    match sets.find(|set| set.rtype == rtype) {
      Some(set) => {
        // All records of a kind have to live equally long (RFC 2181).
        set.seconds = set.seconds.min(seconds);
        if !set.data.contains(&data) {
          set.data.push(data);
        }
      }
      None => self.sets.push(Set {
        rtype,
        seconds,
        data: vec![data],
      }),
    }
  }
}

impl Set {
  fn lines<'a>(&'a self, owner: &'a [u8]) -> impl Iterator<Item = Line<'a>> {
    self.data.iter().map(move |data| Line {
      owner: Cow::Borrowed(owner),
      rtype: self.rtype,
      seconds: self.seconds,
      data: Cow::Borrowed(data),
    })
  }
}

/// The name above, or `None` for the root.
pub fn parent(name: &[u8]) -> Option<&[u8]> {
  let (length, rest) = name.split_first()?;
  rest.get(usize::from(*length)..).filter(|_| *length > 0)
}

fn wire(text: &str) -> Result<Vec<u8>, String> {
  let name = Name::<Vec<u8>>::from_str(text);
  let name = name.map_err(|error| format!("{text}: {error}"))?;
  Ok(name.to_canonical_name::<Vec<u8>>().into_octets())
}

/// The error of the library starts with the place where it stopped, which is after what is wrong, in
/// a text with one more line than what people wrote.
fn place(error: &str) -> String {
  let mut parts = error.splitn(3, ':');
  let mut number = || parts.next()?.parse::<usize>().ok();
  let (Some(line), Some(column)) = (number(), number()) else {
    return error.to_owned();
  };
  let line = line.saturating_sub(if column == 1 { 2 } else { 1 }).max(1);
  format!("line {line}:{}", parts.next().unwrap_or_default())
}

fn is_inside(name: &[u8], zone: &[u8]) -> bool {
  let mut above = std::iter::successors(Some(name), |name| parent(name));
  above.any(|name| name == zone)
}

impl Zone {
  /// # Errors
  /// When a record is wrong or something is missing.
  pub fn load(config: &DnsZone, sites: &[Site]) -> Result<Self, String> {
    let what = |why: String| format!("dns zone {}: {why}", config.name);
    let name = wire(&config.name).map_err(what)?;
    let mut zone = Self {
      nodes: HashMap::from([(name.clone(), Node::default())]),
      name,
    };
    if let Some(file) = &config.file {
      let text = std::fs::read_to_string(file);
      let text = text.map_err(|error| what(format!("{}: {error}", file.display())))?;
      let read = zone.read(&text, config.seconds);
      read.map_err(|error| what(format!("{}: {error}", file.display())))?;
    }
    if let Some(records) = &config.records {
      let read = zone.read(records, config.seconds);
      read.map_err(|error| what(format!("records: {error}")))?;
    }
    zone.complete(config).map_err(what)?;
    for choice in &config.names {
      let name = wire(&choice.name).map_err(what)?;
      let node = zone.node(&name);
      let mut taken = node.sets.iter().map(|set| set.rtype);
      let is_ours = |rtype| matches!(rtype, Rtype::A | Rtype::AAAA | Rtype::HTTPS | Rtype::CNAME);
      if let Some(rtype) = taken.find(|rtype| is_ours(*rtype)) {
        return Err(what(format!(
          "{} leads to sites, so it can't have a record of the kind {rtype} too",
          choice.name
        )));
      }
      node.choice = Some(Choice::new(choice, sites));
    }
    for (name, node) in &zone.nodes {
      if node.set(Rtype::CNAME).is_some() && node.sets.len() > 1 {
        return Err(what(format!(
          "{} is an alias (CNAME), so it can't have other records",
          text_of(name)
        )));
      }
    }
    Ok(zone)
  }

  /// The place for a name, and for all names above it.
  fn node(&mut self, name: &[u8]) -> &mut Node {
    let zone = self.name.clone();
    let above = std::iter::successors(Some(name), |name| parent(name));
    for name in above.take_while(|name| *name != zone).skip(1) {
      if !self.nodes.contains_key(name) {
        self.nodes.insert(name.to_vec(), Node::default());
      }
    }
    self.nodes.entry(name.to_vec()).or_default()
  }

  /// Reads the format of zone files (RFC 1035).
  fn read(&mut self, text: &str, seconds: u32) -> Result<(), String> {
    let mut file = Zonefile::new();
    let origin = Name::from_octets(bytes::Bytes::from(self.name.clone()));
    file.set_origin(origin.map_err(|error| error.to_string())?);
    file.set_default_class(Class::IN);
    file.extend_from_slice(format!("$TTL {seconds}\n").as_bytes());
    file.extend_from_slice(text.as_bytes());
    file.extend_from_slice(b"\n");
    while let Some(entry) = file
      .next_entry()
      .map_err(|error| place(&error.to_string()))?
    {
      let Entry::Record(record) = entry else {
        return Err("$INCLUDE isn't possible, put everything into one file".to_owned());
      };
      let owner = record.owner().to_canonical_name::<Vec<u8>>().into_octets();
      if !is_inside(&owner, &self.name) {
        return Err(format!("{} is not in this zone", text_of(&owner)));
      }
      if record.class() != Class::IN {
        return Err(format!("{}: only the class IN is known", text_of(&owner)));
      }
      let mut data = Vec::new();
      let written = record.data().compose_rdata(&mut data);
      written.map_err(|_| "a record is too long".to_owned())?;
      let node = self.node(&owner);
      node.add(record.rtype(), record.ttl().as_secs(), data);
    }
    Ok(())
  }

  /// Who is responsible, unless the records said it.
  fn complete(&mut self, config: &DnsZone) -> Result<(), String> {
    let own = self.name.clone();
    let seconds = config.seconds;
    let node = self.node(&own);
    if node.set(Rtype::NS).is_none() {
      for server in &config.name_servers {
        node.add(Rtype::NS, seconds, wire(server)?);
      }
    }
    let servers = node.set(Rtype::NS);
    let first = servers.and_then(|set| set.data.first()).cloned();
    let first = first.ok_or("no record of the kind NS says who its name servers are")?;
    if node.set(Rtype::SOA).is_none() {
      let mut data = first;
      match config
        .contact
        .as_deref()
        .and_then(|text| text.split_once('@'))
      {
        Some((user, host)) => {
          // A dot before the `@` is part of the first label.
          let length = u8::try_from(user.len()).ok().filter(|length| *length < 64);
          data.push(length.ok_or("contact is too long")?);
          data.extend(user.as_bytes());
          data.extend(wire(host)?);
        }
        None => {
          data.extend(b"\x0ahostmaster");
          data.extend(&own);
        }
      }
      // A number for copies of the zone, which nobody gets, and the times for them.
      for number in [1, 86_400, 7200, 3_600_000, NOTHING.min(seconds)] {
        data.extend(u32::to_be_bytes(number));
      }
      node.add(Rtype::SOA, seconds, data);
    }
    Ok(())
  }

  /// What the zone says about a name in it. The second part says whether only this client gets
  /// this answer.
  pub fn answer(&self, asked: &Asked, now: &Now<'_>) -> (Reply<'_>, bool) {
    let mut reply = Reply::new(Rcode::NOERROR);
    reply.is_own = true;
    let mut is_chosen = false;
    let mut owner = asked.key.clone();
    for _ in 0..MOST_ALIASES {
      if let Some((cut, servers)) = self.cut(&owner, asked.rtype) {
        self.refer(&mut reply, cut, servers);
        break;
      }
      let Some(node) = self.find(&owner) else {
        reply.code = Rcode::NXDOMAIN;
        self.say_nothing(&mut reply);
        break;
      };
      if let Some(choice) = &node.choice
        && matches!(asked.rtype, Rtype::A | Rtype::AAAA | Rtype::HTTPS)
      {
        is_chosen = true;
        let addresses = choice.addresses(now);
        let data: Vec<Vec<u8>> = match asked.rtype {
          Rtype::HTTPS => choice.https(&addresses).into_iter().collect(),
          rtype => {
            let bytes = |address: &std::net::IpAddr| match address {
              std::net::IpAddr::V4(address) => (Rtype::A, address.octets().to_vec()),
              std::net::IpAddr::V6(address) => (Rtype::AAAA, address.octets().to_vec()),
            };
            let all = addresses.iter().map(bytes);
            let fitting = all.filter(|(kind, _)| *kind == rtype);
            fitting.map(|(_, data)| data).collect()
          }
        };
        if data.is_empty() {
          self.say_nothing(&mut reply);
        }
        reply.answers.extend(data.into_iter().map(|data| Line {
          owner: Cow::Owned(owner.clone()),
          rtype: asked.rtype,
          seconds: choice.config.seconds,
          data: Cow::Owned(data),
        }));
        break;
      }
      let own = |line: Line<'_>| Line {
        owner: Cow::Owned(line.owner.into_owned()),
        rtype: line.rtype,
        seconds: line.seconds,
        data: Cow::Owned(line.data.into_owned()),
      };
      if asked.rtype == Rtype::ANY {
        reply.answers.push(Line {
          owner: Cow::Owned(owner.clone()),
          rtype: Rtype::HINFO,
          seconds: NOTHING,
          data: Cow::Borrowed(NOT_ALL),
        });
        break;
      }
      if let Some(set) = node.set(asked.rtype) {
        reply.answers.extend(set.lines(&owner).map(own));
        break;
      }
      let alias = node.set(Rtype::CNAME);
      let Some((set, target)) = alias.and_then(|set| Some((set, set.data.first()?))) else {
        self.say_nothing(&mut reply);
        break;
      };
      reply.answers.extend(set.lines(&owner).map(own));
      let target = Name::from_slice(target).map(|name| name.to_canonical_name::<Vec<u8>>());
      let Ok(target) = target else { break };
      owner = target.into_octets();
      if !is_inside(&owner, &self.name) {
        // Whoever asked goes on elsewhere.
        break;
      }
    }
    (reply, is_chosen)
  }

  /// The records for a name, also through a `*`.
  fn find(&self, name: &[u8]) -> Option<&Node> {
    if let Some(node) = self.nodes.get(name) {
      return Some(node);
    }
    let mut above = std::iter::successors(parent(name), |name| parent(name));
    let closest = above.find(|name| self.nodes.contains_key(*name))?;
    let mut star = b"\x01*".to_vec();
    star.extend(closest);
    self.nodes.get(&star)
  }

  /// The highest name below the zone, on the way to this one, that others are responsible for.
  fn cut(&self, name: &[u8], rtype: Rtype) -> Option<(&[u8], &Set)> {
    let above = std::iter::successors(Some(name), |name| parent(name));
    let above = above.take_while(|name| *name != self.name);
    let cuts = above.filter_map(|name| {
      let (name, node) = self.nodes.get_key_value(name)?;
      Some((name.as_slice(), node.set(Rtype::NS)?))
    });
    // What is signed about the other side is on this side.
    cuts
      .last()
      .filter(|(cut, _)| *cut != name || rtype != Rtype::DS)
  }

  fn refer<'a>(&'a self, reply: &mut Reply<'a>, cut: &'a [u8], servers: &'a Set) {
    reply.is_own = !reply.answers.is_empty();
    reply.authority.extend(servers.lines(cut));
    for server in &servers.data {
      let Ok(name) = Name::from_slice(server) else {
        continue;
      };
      let name = name.to_canonical_name::<Vec<u8>>().into_octets();
      let Some((name, node)) = self.nodes.get_key_value(&name) else {
        continue;
      };
      let addresses = node.sets.iter();
      let addresses = addresses.filter(|set| matches!(set.rtype, Rtype::A | Rtype::AAAA));
      let lines = addresses.flat_map(|set| set.lines(name));
      reply.additional.extend(lines);
    }
  }

  /// Adds how long others may believe that there is nothing (RFC 2308).
  fn say_nothing<'a>(&'a self, reply: &mut Reply<'a>) {
    let node = self.nodes.get(&self.name);
    let Some(set) = node.and_then(|node| node.set(Rtype::SOA)) else {
      return;
    };
    let lines = set.lines(&self.name).take(1).map(|line| {
      let least = line
        .data
        .last_chunk()
        .map(|bytes| u32::from_be_bytes(*bytes));
      Line {
        seconds: line.seconds.min(least.unwrap_or(NOTHING)),
        ..line
      }
    });
    reply.authority.extend(lines);
  }
}

#[cfg(test)]
mod tests {
  use limentin_config::Config;

  use super::*;
  use crate::question::tests::asked;

  const RECORDS: &str = r#"
@            MX    10 mail
mail    600  A     192.0.2.25
www          CNAME web
web          A     192.0.2.1
web          A     192.0.2.2
web          AAAA  2001:db8::1
out          CNAME www.example.net.
loop         CNAME loop
*.dev        A     192.0.2.9
a.deep.name  TXT   "far down"
sub          NS    ns.sub
ns.sub       A     192.0.2.53
sub          DS    1 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
modern       HTTPS 1 . alpn=h3,h2 ipv4hint=192.0.2.1
"#;

  fn config(records: &str, names: &str) -> Config {
    let text = format!(
      r#"
      [[dns]]
      name = "public"
      listen = "127.0.0.1:53"
      [[dns_zones]]
      name = "example.com"
      name_servers = ["ns1.example.com", "ns2.example.net"]
      contact = "dns.team@example.com"
      records = '''{records}'''
      {names}
      [[sites]]
      name = "paris"
      addresses = ["203.0.113.1", "2001:db8:1::1"]
      [[sites]]
      name = "london"
      addresses = ["203.0.113.2"]
      "#
    );
    Config::parse(&text).unwrap_or_else(|error| panic!("{error}"))
  }

  fn zone(records: &str, names: &str) -> Result<Zone, String> {
    let config = config(records, names);
    let zone = config.dns_zones.first().expect("one");
    Zone::load(zone, &config.sites)
  }

  fn ask(zone: &Zone, name: &str, rtype: Rtype) -> String {
    let now = Now {
      is_up: &|_| true,
      holds: &|_| true,
      client: "10.0.0.1".parse().expect("an address"),
      time: 0,
    };
    let (reply, _) = zone.answer(&asked(name, rtype), &now);
    let lines = |lines: &[Line<'_>]| {
      let line = |line: &Line<'_>| {
        let data = match *line.data {
          [a, b, c, d] => format!("{a}.{b}.{c}.{d}"),
          _ => format!("{} bytes", line.data.len()),
        };
        let (owner, seconds) = (text_of(&line.owner), line.seconds);
        format!("{owner} {seconds} {} {data}", line.rtype)
      };
      lines.iter().map(line).collect::<Vec<_>>().join(", ")
    };
    let own = if reply.is_own { "own" } else { "other" };
    let parts = [&reply.answers, &reply.authority, &reply.additional];
    let [answers, authority, additional] = parts.map(|part| lines(part));
    format!(
      "{} {own} [{answers}] [{authority}] [{additional}]",
      reply.code
    )
  }

  #[test]
  fn answers_as_the_standard_says() {
    let zone = zone(RECORDS, "").unwrap_or_else(|error| panic!("{error}"));
    let nothing = "[] [example.com 300 SOA 59 bytes] []";
    for (name, rtype, answer) in [
      (
        "Web.Example.com",
        Rtype::A,
        "NOERROR own [web.example.com 3600 A 192.0.2.1, web.example.com 3600 A 192.0.2.2] [] []",
      ),
      (
        "mail.example.com",
        Rtype::A,
        "NOERROR own [mail.example.com 600 A 192.0.2.25] [] []",
      ),
      (
        "mail.example.com",
        Rtype::AAAA,
        &format!("NOERROR own {nothing}"),
      ),
      (
        "nobody.example.com",
        Rtype::A,
        &format!("NXDOMAIN own {nothing}"),
      ),
      (
        "www.example.com",
        Rtype::AAAA,
        "NOERROR own [www.example.com 3600 CNAME 17 bytes, web.example.com 3600 AAAA 16 bytes] [] []",
      ),
      (
        "www.example.com",
        Rtype::CNAME,
        "NOERROR own [www.example.com 3600 CNAME 17 bytes] [] []",
      ),
      (
        "out.example.com",
        Rtype::A,
        "NOERROR own [out.example.com 3600 CNAME 17 bytes] [] []",
      ),
      (
        "x.y.dev.example.com",
        Rtype::A,
        "NOERROR own [x.y.dev.example.com 3600 A 192.0.2.9] [] []",
      ),
      (
        "deep.name.example.com",
        Rtype::A,
        &format!("NOERROR own {nothing}"),
      ),
      (
        "name.example.com",
        Rtype::TXT,
        &format!("NOERROR own {nothing}"),
      ),
      (
        "a.b.sub.example.com",
        Rtype::A,
        "NOERROR other [] [sub.example.com 3600 NS 20 bytes] [ns.sub.example.com 3600 A 192.0.2.53]",
      ),
      (
        "sub.example.com",
        Rtype::DS,
        "NOERROR own [sub.example.com 3600 DS 36 bytes] [] []",
      ),
      (
        "web.example.com",
        Rtype::ANY,
        "NOERROR own [web.example.com 300 HINFO 9 bytes] [] []",
      ),
      (
        "modern.example.com",
        Rtype::HTTPS,
        "NOERROR own [modern.example.com 3600 HTTPS 21 bytes] [] []",
      ),
      (
        "example.com",
        Rtype::NS,
        "NOERROR own [example.com 3600 NS 17 bytes, example.com 3600 NS 17 bytes] [] []",
      ),
    ] {
      assert_eq!(ask(&zone, name, rtype), answer, "{name} {rtype}");
    }
    let around = ask(&zone, "loop.example.com", Rtype::A);
    assert_eq!(around.matches("CNAME").count(), MOST_ALIASES);
  }

  #[test]
  fn a_name_with_sites_has_addresses_and_https() {
    let names = r#"
      names = [{ name = "shop", sites = ["paris"], https = ["h3", "h2"], seconds = 20 }]
    "#;
    let zone = zone("shop TXT hello", names).unwrap_or_else(|error| panic!("{error}"));
    for (rtype, answer) in [
      (Rtype::A, "[shop.example.com 20 A 203.0.113.1]"),
      (Rtype::AAAA, "[shop.example.com 20 AAAA 16 bytes]"),
      // Priority, the same host, h3 and h2, and both addresses.
      (Rtype::HTTPS, "[shop.example.com 20 HTTPS 41 bytes]"),
      (Rtype::TXT, "[shop.example.com 3600 TXT 6 bytes]"),
      (Rtype::MX, "[]"),
    ] {
      let said = ask(&zone, "shop.example.com", rtype);
      assert!(said.starts_with(&format!("NOERROR own {answer}")), "{said}");
    }
  }

  #[test]
  fn refuses_what_is_wrong_and_says_where() {
    for (records, names, words) in [
      ("www A 192.0.2.300", "", "records: line 1: expected"),
      (
        "a A 192.0.2.1\nwww A 192.0.2.300 ; no",
        "",
        "records: line 2: expected",
      ),
      ("www TXTT hello", "", "records: line 1:"),
      (
        "www.other.test. A 192.0.2.3",
        "",
        "www.other.test is not in this zone",
      ),
      ("$INCLUDE more.zone", "", "$INCLUDE isn't possible"),
      ("a CNAME b\na A 192.0.2.1", "", "a.example.com is an alias"),
      (
        "shop A 192.0.2.1",
        "names = [{ name = \"shop\", sites = [\"paris\"] }]",
        "it can't have a record of the kind A",
      ),
    ] {
      let error = zone(records, names).expect_err(words);
      assert!(error.contains(words), "{error}");
    }
  }
}
