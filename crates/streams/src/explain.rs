//! What would become of a connection to a stream, without making one.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use http::Uri;
use limentin_base::Name;
use limentin_client::TlsFacts;
use limentin_config::{Action, AnswerBody, Condition, Protocol, Rule, Stream};
use limentin_dns::Asked;
use limentin_expression::{Facts, Found};
use limentin_rules::select_stream;
use limentin_stream::Hello;

use crate::Rooms;
use crate::dns::own_answer;
use crate::talk::{Between, DnsFacts, Seen, Talk};

/// `tcp://db.example.com:5432` is a connection to that port, with that host in its TLS.
///
/// # Errors
/// When the address says too little.
pub fn explain(
  rooms: &dyn Rooms,
  url: &Uri,
  client: Option<IpAddr>,
  protocol: Protocol,
) -> Result<Vec<String>, String> {
  let host = url.authority().ok_or("the address has no host")?;
  let port = host.port_u16().ok_or("the address needs a port")?;
  let host = host.host().to_ascii_lowercase();
  let config = rooms.config();
  let streams = || {
    let streams = config.streams.iter();
    streams.filter(move |stream| stream.enabled && stream.protocol == protocol)
  };
  let mut addresses = streams()
    .flat_map(|stream| &stream.listen)
    .filter(|address| address.port() == port);
  // The one that was named, or any at this port.
  let named = addresses
    .clone()
    .find(|address| address.ip().to_string() == host);
  let Some(listen) = named.or_else(|| addresses.next()).copied() else {
    let protocol = protocol.name();
    return Ok(vec![format!("no stream listens on {protocol} port {port}")]);
  };
  let is_name = protocol == Protocol::Tcp && host.parse::<IpAddr>().is_err();
  let host = is_name.then_some(host);
  let Some(stream) = select_stream(&config.streams, protocol, listen, host.as_deref()) else {
    return Ok(vec![format!(
      "no stream on {listen} has the host {}",
      host.as_deref().unwrap_or("that is missing here")
    )]);
  };
  let client = client.unwrap_or(Ipv4Addr::LOCALHOST.into());
  let between = Between {
    listen,
    local: listen,
    client: SocketAddr::new(client, 0),
    private_link: None,
  };
  let mut talk = Talk::new(None, stream, between);
  if stream.pass_tls {
    talk.hello = Some(Hello {
      host,
      alpn: Vec::new(),
    });
  } else if rooms.tls().get(listen).is_some() {
    talk.tls = Some(TlsFacts::imagined(host.as_deref().unwrap_or("")));
  }
  let mut lines = vec![format!("stream {} on {listen} takes it", stream.name)];
  let seen = Seen { talk: &talk, rooms };
  match follow(stream, seen, &mut lines) {
    Next::Answer(_) => lines.push("the gateway answers by itself".to_owned()),
    Next::Refuse => lines.push("the gateway closes it".to_owned()),
    Next::Pool(Some(pool)) => lines.push(format!("pool {pool} gets it")),
    Next::Pool(None) => lines.push("nothing is left to do, so the gateway closes it".to_owned()),
  }
  Ok(lines)
}

/// `dns://192.0.2.1:53/www.example.com?type=AAAA` is a question to that address.
///
/// # Errors
/// When the address is no question.
pub fn explain_dns(
  rooms: &dyn Rooms,
  url: &Uri,
  client: Option<IpAddr>,
) -> Result<Vec<String>, String> {
  let kind = url.query().and_then(|query| query.strip_prefix("type="));
  let asked = Asked::new(url.path().trim_matches('/'), kind.unwrap_or("A"));
  let asked = asked.ok_or("write it like dns://192.0.2.1:53/www.example.com?type=AAAA")?;
  let port = url.port_u16().unwrap_or(53);
  let config = rooms.config();
  let mut streams = config.streams.iter().filter(|one| one.dns && one.enabled);
  let found = streams.find_map(|stream| {
    let mut listen = stream.listen.iter();
    Some((stream, *listen.find(|address| address.port() == port)?))
  });
  let Some((stream, listen)) = found else {
    return Ok(vec![format!("no dns listens on port {port}")]);
  };
  let client = client.unwrap_or(Ipv4Addr::LOCALHOST.into());
  let between = Between {
    listen,
    local: listen,
    client: SocketAddr::new(client, 0),
    private_link: None,
  };
  let mut talk = Talk::new(None, stream, between);
  talk.dns = Some(DnsFacts::of(&asked, client));
  let mut lines = vec![format!("dns {} on {listen} takes it", stream.name)];
  let seen = Seen { talk: &talk, rooms };
  let pool = match follow(stream, seen, &mut lines) {
    Next::Answer(text) => {
      lines.push(format!("the rule answers {text}"));
      return Ok(lines);
    }
    Next::Refuse => {
      lines.push("it is refused".to_owned());
      return Ok(lines);
    }
    Next::Pool(pool) => pool,
  };
  let server = rooms.dns().servers.get(&stream.name);
  let server = server.ok_or("this dns is gone")?;
  if let Some(own) = own_answer(server, &asked, &talk, rooms) {
    lines.extend(sites_of(&asked.host(), seen));
    lines.push(format!("one of its zones answers {}", own.code));
    let records = limentin_dns::records_of(&own.bytes).into_iter();
    lines.extend(records.map(|record| format!("    {record}")));
    return Ok(lines);
  }
  lines.push(match pool {
    None => "it is in none of its zones, so it is refused".to_owned(),
    Some(_) if !server.config.is_for(client) => {
      format!("it is in none of its zones, and {client} is not in `clients`, so it is refused")
    }
    Some(pool) => format!("pool {pool} is asked, unless the answer is already here"),
  });
  Ok(lines)
}

/// The sites that a name can lead to, and how they are.
fn sites_of(host: &str, seen: Seen<'_>) -> Vec<String> {
  let rooms = seen.rooms;
  let config = rooms.config();
  let mut lines = Vec::new();
  let names = config.dns_zones.iter().flat_map(|zone| &zone.names);
  for one in names
    .filter(|name| name.name == host)
    .flat_map(|name| &name.sites)
  {
    let site = config.sites.iter().find(|site| site.name == one.site);
    let state = site.map(|site| rooms.dns().state(site, config, rooms.pools()).name());
    lines.push(format!(
      "site {} is {}, group {}, weight {}",
      one.site,
      state.unwrap_or("gone"),
      one.group,
      one.weight
    ));
    lines.extend(one.when.iter().map(|when| {
      let holds = when.holds(&seen, &mut Found::default());
      let answer = if holds { "yes" } else { "no" };
      format!("    {answer}: {}", when.text())
    }));
  }
  lines
}

enum Next<'a> {
  Pool(Option<&'a Name>),
  /// With this text.
  Answer(String),
  Refuse,
}

/// Goes through the rules, and says what each one did.
fn follow<'a>(stream: &'a Stream, seen: Seen<'_>, lines: &mut Vec<String>) -> Next<'a> {
  let mut pool = stream.pool.as_ref();
  for rule in &stream.rules {
    if !says_yes(rule, seen, lines) {
      continue;
    }
    for action in &rule.actions {
      match action {
        Action::Pool(chosen) => pool = Some(chosen),
        Action::Answer(answer) => {
          let text = match &answer.body {
            AnswerBody::Text(text) => text.fill(&seen, &Found::default()).into_owned(),
            AnswerBody::File(file) => file.display().to_string(),
          };
          return Next::Answer(text);
        }
        Action::Refuse => return Next::Refuse,
        Action::Limit(name) => {
          lines.push(format!(
            "    count it for limiter {name}, which may refuse it"
          ));
        }
        Action::Count(name) => lines.push(format!("    count it in counter {name}")),
        _ => {}
      }
    }
    if rule.last {
      break;
    }
  }
  Next::Pool(pool)
}

fn says_yes(rule: &Rule, seen: Seen<'_>, lines: &mut Vec<String>) -> bool {
  let Some(when) = &rule.when else {
    lines.push(format!("{}: always", rule.place));
    return true;
  };
  let holds = when.holds(&seen, &mut Found::default());
  let answer = if holds { "yes" } else { "no" };
  lines.push(format!("{}: {answer}: {}", rule.place, when.text()));
  lines.extend(values(when, seen));
  holds
}

/// What the condition looked at.
fn values(when: &Condition, seen: Seen<'_>) -> Vec<String> {
  let mut said: Vec<String> = Vec::new();
  for field in when.fields() {
    let value = seen.get(field);
    let value = value.map_or_else(|| "nothing".to_owned(), |value| format!("{value:?}"));
    let line = format!("    {} is {value}", field.name());
    if !said.contains(&line) {
      said.push(line);
    }
  }
  said
}
