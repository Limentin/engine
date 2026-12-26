//! What would become of a connection to a stream, without making one.

use std::net::{Ipv4Addr, SocketAddr};

use limentin_client::TlsFacts;
use limentin_config::{Action, Condition, Protocol, Rule};
use limentin_expression::{Facts, Found};
use limentin_rules::select_stream;
use limentin_stream::Hello;

use crate::explain::Question;
use crate::snapshot::Snapshot;
use crate::talk::{Between, Seen, Talk};

/// `tcp://db.example.com:5432` is a connection to that port, with that host in its TLS.
pub fn explain_stream(
  snapshot: &Snapshot,
  question: &Question,
  protocol: Protocol,
) -> Result<Vec<String>, String> {
  let host = question.url.authority().ok_or("the address has no host")?;
  let port = host.port_u16().ok_or("the address needs a port")?;
  let host = host.host().to_ascii_lowercase();
  let config = &snapshot.config;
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
  let is_name = protocol == Protocol::Tcp && host.parse::<std::net::IpAddr>().is_err();
  let host = is_name.then_some(host);
  let Some(stream) = select_stream(&config.streams, protocol, listen, host.as_deref()) else {
    return Ok(vec![format!(
      "no stream on {listen} has the host {}",
      host.as_deref().unwrap_or("that is missing here")
    )]);
  };
  let client = question.client.unwrap_or(Ipv4Addr::LOCALHOST.into());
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
  } else if snapshot.tls.get(listen).is_some() {
    talk.tls = Some(TlsFacts::imagined(host.as_deref().unwrap_or("")));
  }
  let mut lines = vec![format!("stream {} on {listen} takes it", stream.name)];
  let seen = Seen {
    talk: &talk,
    snapshot,
  };
  let mut pool = stream.pool.as_ref();
  for rule in &stream.rules {
    if !says_yes(rule, seen, &mut lines) {
      continue;
    }
    for action in &rule.actions {
      match action {
        Action::Pool(chosen) => pool = Some(chosen),
        Action::Answer(_) => {
          lines.push("the gateway answers by itself".to_owned());
          return Ok(lines);
        }
        Action::Refuse => {
          lines.push("the gateway closes it".to_owned());
          return Ok(lines);
        }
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
  lines.push(match pool {
    Some(pool) => format!("pool {pool} gets it"),
    None => "nothing is left to do, so the gateway closes it".to_owned(),
  });
  Ok(lines)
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
