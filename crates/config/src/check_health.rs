use std::path::PathBuf;

use http::HeaderValue;

use crate::check::{Result, above_zero, check_host, check_protocol, seconds, wrong};
use crate::{Agent, Check, Health, HealthRequest, HostPattern, Protocol, file};

/// The most bytes of a question, or of what an answer has to have in it.
const LONGEST: usize = 1024;

pub fn check_health(what: &str, health: file::Health) -> Result<Health> {
  let what = format!("{what}: health");
  Ok(Health {
    interval: seconds(
      &format!("{what}: interval_seconds"),
      health.interval_seconds,
    )?,
    timeout: seconds(&format!("{what}: timeout_seconds"), health.timeout_seconds)?,
    rise: above_zero(&format!("{what}: rise"), health.rise)?,
    fall: above_zero(&format!("{what}: fall"), health.fall)?,
    check: check_kind(&what, health)?,
  })
}

pub fn check_agent(what: &str, agent: &file::Agent) -> Result<Agent> {
  if agent.port == 0 {
    return wrong(format!("{what}: agent: port must be above 0"));
  }
  Ok(Agent {
    port: agent.port,
    interval: seconds(
      &format!("{what}: agent: interval_seconds"),
      agent.interval_seconds,
    )?,
  })
}

fn check_kind(what: &str, health: file::Health) -> Result<Check> {
  let kinds = [
    health.path.is_some(),
    health.grpc.is_some(),
    health.send.is_some() || health.expect.is_some(),
    health.dns.is_some(),
    health.command.is_some(),
    health.mqtt,
  ];
  if kinds.into_iter().filter(|is_there| *is_there).count() > 1 {
    return wrong(format!(
      "{what}: write only one of path, grpc, send with expect, dns, mqtt and command"
    ));
  }
  if health.path.is_none() && (health.host.is_some() || health.statuses.is_some()) {
    return wrong(format!("{what}: host and statuses need a path"));
  }
  let protocol = health
    .protocol
    .as_deref()
    .map(|name| check_protocol(what, name))
    .transpose()?;
  let has_protocol = health.dns.is_some() || health.send.is_some() || health.expect.is_some();
  if protocol.is_some() && !has_protocol {
    return wrong(format!("{what}: protocol needs dns, or send and expect"));
  }
  if let Some(path) = &health.path {
    return check_request(what, path, &health);
  }
  if let Some(name) = health.grpc {
    if name.len() > 127 {
      return wrong(format!("{what}: the name for grpc is too long"));
    }
    return Ok(Check::Grpc(name));
  }
  if let Some(name) = health.dns {
    let is_name = name == "." || is_dns_name(name.trim_end_matches('.'));
    if !is_name {
      return wrong(format!("{what}: {name:?} is no name to ask a DNS server"));
    }
    return Ok(Check::Dns {
      protocol: protocol.unwrap_or(Protocol::Udp),
      name,
    });
  }
  if health.mqtt {
    return Ok(Check::Mqtt);
  }
  if let Some(command) = health.command {
    // It runs in whatever folder the gateway was started from.
    if !command.starts_with('/') {
      return wrong(format!("{what}: write the whole path of the command"));
    }
    return Ok(Check::Command(PathBuf::from(command)));
  }
  if has_protocol {
    let send = check_bytes(what, health.send.as_deref())?;
    let protocol = protocol.unwrap_or(Protocol::Tcp);
    if protocol == Protocol::Udp && send.is_empty() {
      return wrong(format!("{what}: with UDP, a server only answers to send"));
    }
    return Ok(Check::Say {
      protocol,
      send,
      expect: check_bytes(what, health.expect.as_deref())?,
    });
  }
  Ok(Check::Connect)
}

fn check_request(what: &str, path: &str, health: &file::Health) -> Result<Check> {
  let statuses = health.statuses.as_deref().unwrap_or("200-399");
  let number = |text: &str| text.trim().parse::<u16>().ok();
  let range = match statuses.split_once('-') {
    Some((from, to)) => number(from).zip(number(to)),
    None => number(statuses).map(|status| (status, status)),
  };
  let range = range.filter(|(from, to)| (100..=599).contains(from) && from <= to);
  let Some(statuses) = range else {
    return wrong(format!(
      "{what}: statuses is 200 or 200-399, not {statuses:?}"
    ));
  };
  let Some(path) = path.parse().ok().filter(|_| path.starts_with('/')) else {
    return wrong(format!("{what}: {path:?} is not a path"));
  };
  Ok(Check::Http(HealthRequest {
    path,
    host: match &health.host {
      Some(host) if check_host(host).is_none() => {
        return wrong(format!("{what}: {host:?} is not a host"));
      }
      Some(host) => HeaderValue::from_str(host).ok(),
      None => None,
    },
    statuses,
  }))
}

fn is_dns_name(name: &str) -> bool {
  name.len() <= 253
    && name.split('.').all(|label| label.len() <= 63)
    && matches!(check_host(name), Some(HostPattern::Exact(_)))
}

/// A text, or `hex:0a1b` for bytes that aren't one.
fn check_bytes(what: &str, text: Option<&str>) -> Result<Vec<u8>> {
  let text = text.unwrap_or_default();
  let bytes = match text.strip_prefix("hex:") {
    None => Some(text.as_bytes().to_vec()),
    Some(digits) => read_hex(digits),
  };
  match bytes {
    Some(bytes) if bytes.len() <= LONGEST => Ok(bytes),
    Some(_) => wrong(format!(
      "{what}: send and expect have at most {LONGEST} bytes"
    )),
    None => wrong(format!("{what}: {text:?} is not written in hex")),
  }
}

pub fn read_hex(digits: &str) -> Option<Vec<u8>> {
  let digits: Option<Vec<u32>> = digits.chars().map(|digit| digit.to_digit(16)).collect();
  let digits = digits?;
  let (pairs, rest) = digits.as_chunks::<2>();
  let byte = |[high, low]: &[u32; 2]| u8::try_from(high * 16 + low).ok();
  rest.is_empty().then(|| pairs.iter().map(byte).collect())?
}

#[cfg(test)]
mod tests {
  use super::*;

  fn check(health: &str) -> std::result::Result<Check, String> {
    let health: file::Health = toml::from_str(health).expect("the fields of a check");
    check_health("p", health)
      .map(|health| health.check)
      .map_err(|error| error.to_string())
  }

  #[test]
  fn reads_every_kind_of_check() {
    assert_eq!(check(""), Ok(Check::Connect));
    assert_eq!(
      check("send = \"PING\\r\\n\"\nexpect = \"hex:2b504f4e47\""),
      Ok(Check::Say {
        protocol: Protocol::Tcp,
        send: b"PING\r\n".to_vec(),
        expect: b"+PONG".to_vec(),
      })
    );
    let dns = |protocol, name: &str| Check::Dns {
      protocol,
      name: name.to_owned(),
    };
    assert_eq!(check("dns = \"a.com\""), Ok(dns(Protocol::Udp, "a.com")));
    assert_eq!(
      check("dns = \".\"\nprotocol = \"tcp\""),
      Ok(dns(Protocol::Tcp, "."))
    );
    assert_eq!(
      check("command = \"/bin/true\""),
      Ok(Check::Command("/bin/true".into()))
    );
  }

  #[test]
  fn refuses_checks_that_can_not_work() {
    for (health, words) in [
      ("path = \"/\"\ndns = \"a\"", "only one of"),
      ("host = \"a\"", "need a path"),
      ("protocol = \"udp\"", "protocol needs"),
      ("protocol = \"udp\"\nexpect = \"a\"", "only answers to send"),
      ("command = \"check.sh\"", "whole path"),
      ("send = \"hex:1\"", "in hex"),
      ("send = \"hex:zz\"", "in hex"),
      ("dns = \"*.a.com\"", "no name to ask"),
      ("dns = \"a..com\"", "no name to ask"),
    ] {
      let error = check(health).expect_err(health);
      assert!(error.contains(words), "{health}: {error}");
    }
  }
}
