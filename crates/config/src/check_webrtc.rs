use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use crate::check::{Result, check_listen, check_name, count, seconds, wrong};
use crate::{Http3, Listener, Relay, UdpListener, VirtualServer, WebRtc, file, is_behind};

pub fn check_webrtc(
  written: Vec<file::WebRtc>,
  virtual_servers: &[VirtualServer],
  listeners: &[Listener],
  udp: &[UdpListener],
) -> Result<Vec<WebRtc>> {
  let mut all: Vec<WebRtc> = Vec::new();
  let mut relays = HashSet::new();
  for one in written {
    let name = check_name("webrtc", &one.name)?;
    let what = format!("webrtc {name}");
    if all.iter().any(|other| other.name == name) {
      return wrong(format!("two webrtc addresses are named {name}"));
    }
    let Ok(listen) = one.listen.parse::<SocketAddr>() else {
      return wrong(format!(
        "{what}: listen is one address, for example 0.0.0.0:443"
      ));
    };
    let udp = udp.iter().map(|udp| ("a stream", udp.address));
    let quic = listeners.iter().filter(|one| one.http3 != Http3::Off);
    // On exactly the same address, both share it.
    let quic = quic.filter(|quic| quic.address != listen);
    let quic = quic.map(|quic| ("HTTP/3", quic.address));
    let calls = all.iter().map(|other| ("another webrtc", other.listen));
    let mut taken = udp.chain(quic).chain(calls);
    if let Some((who, other)) = taken.find(|(_, other)| overlap(listen, *other)) {
      return wrong(format!("{what}: {who} already has {other} with UDP"));
    }
    let public = match one.public {
      Some(public) => public
        .0
        .iter()
        .map(|text| check_public(&what, text))
        .collect::<Result<Vec<_>>>()?,
      None if listen.ip().is_unspecified() => Vec::new(),
      None => vec![(listen.ip(), None)],
    };
    if public.is_empty() {
      return wrong(format!(
        "{what}: with {listen}, it also needs public, the addresses where clients find it"
      ));
    }
    let relay = one.relay.map(|relay| check_relay(&what, relay, listeners));
    let relay = relay.transpose()?;
    let of_relay = relay.iter().flat_map(|relay| &relay.listen);
    for address in of_relay {
      if !relays.insert(*address) {
        return wrong(format!(
          "{what}: another one already has a relay on {address}"
        ));
      }
    }
    all.push(WebRtc {
      listen,
      public,
      calls: count(&format!("{what}: calls"), one.calls)?,
      calls_per_client: count(&format!("{what}: calls_per_client"), one.calls_per_client)?,
      paths_per_call: count(&format!("{what}: paths_per_call"), one.paths_per_call)?,
      silence: seconds(&format!("{what}: silence_seconds"), one.silence_seconds)?,
      relay,
      name,
    });
  }
  for server in virtual_servers {
    for route in &server.routes {
      if let Some(name) = &route.webrtc
        && all.iter().all(|one| one.name != *name)
      {
        return wrong(format!(
          "virtual server {}: route {}: there is no webrtc named {name}",
          server.name, route.path
        ));
      }
    }
  }
  Ok(all)
}

fn overlap(one: SocketAddr, other: SocketAddr) -> bool {
  one.port() != 0
    && (one == other
      || is_behind(one, std::iter::once(other))
      || is_behind(other, std::iter::once(one)))
}

/// `203.0.113.7` or `203.0.113.7:443`.
fn check_public(what: &str, text: &str) -> Result<(IpAddr, Option<u16>)> {
  let only_ip = text.parse().map(|ip| (ip, None));
  let with_port = || {
    text
      .parse::<SocketAddr>()
      .map(|both| (both.ip(), Some(both.port())))
  };
  match only_ip.or_else(|_| with_port()) {
    Ok((ip, port)) if !ip.is_unspecified() && port != Some(0) => Ok((ip, port)),
    _ => wrong(format!(
      "{what}: {text:?} in public is not an address that a client can reach"
    )),
  }
}

fn check_relay(what: &str, relay: file::Relay, listeners: &[Listener]) -> Result<Relay> {
  let what = format!("{what}: relay");
  let listen = check_listen(&what, &relay.listen.0)?;
  for address in &listen {
    if listeners.iter().all(|one| one.address != *address) {
      return wrong(format!("{what}: no virtual server listens on {address}"));
    }
  }
  let is_url = |url: &&String| {
    let rest = url.strip_prefix("turn:").or(url.strip_prefix("turns:"));
    let is_safe = |byte: u8| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'<' | b'>' | b';');
    rest.is_some_and(|rest| !rest.is_empty() && rest.bytes().all(is_safe))
      && url.ends_with("?transport=tcp")
  };
  let urls = relay.urls.0;
  if urls.is_empty() || !urls.iter().all(|url| is_url(&url)) {
    return wrong(format!(
      "{what}: urls are such as turns:calls.example.com:443?transport=tcp"
    ));
  }
  Ok(Relay {
    listen,
    urls,
    secret_file: relay.secret_file.map(PathBuf::from),
    lifetime: seconds(&format!("{what}: lifetime_seconds"), relay.lifetime_seconds)?,
  })
}

#[cfg(test)]
mod tests {
  use crate::{Config, WebRtc};

  const START: &str = r#"
    [[virtual_servers]]
    name = "v"
    listen = "127.0.0.1:80"
    routes = [{ path = "/", pool = "p", webrtc = "calls" }]
    [[pools]]
    name = "p"
    servers = ["127.0.0.1:1"]
    [[webrtc]]
    name = "calls"
  "#;

  fn webrtc(rest: &str) -> Result<WebRtc, String> {
    let config = Config::parse(&format!("{START}{rest}"));
    let config = config.map_err(|error| error.to_string())?;
    Ok(config.webrtc[0].clone())
  }

  #[test]
  fn clients_have_to_know_where_it_is() {
    let own = webrtc("listen = \"10.0.0.1:443\"").expect("a config");
    assert_eq!(
      own.public,
      [("10.0.0.1".parse().expect("an address"), None)]
    );
    let all = "listen = \"0.0.0.0:443\"";
    let error = webrtc(all).expect_err("where?");
    assert!(error.contains("needs public"), "{error}");
    let known = format!("{all}\npublic = [\"203.0.113.7\", \"[2001:db8::7]:5000\"]");
    let known = webrtc(&known).expect("a config");
    let ports: Vec<_> = known.public.iter().map(|(_, port)| *port).collect();
    assert_eq!(ports, [None, Some(5000)]);
    for public in ["0.0.0.0", "calls.example.com", "10.0.0.1:0"] {
      let error = webrtc(&format!("{all}\npublic = \"{public}\"")).expect_err(public);
      assert!(error.contains("can reach"), "{error}");
    }
  }

  #[test]
  fn it_shares_its_port_only_with_http3() {
    let stream = "listen = \"10.0.0.1:53\"\n[[streams]]\nname = \"s\"\nprotocol = \"udp\"\n\
                  listen = \"0.0.0.0:53\"\npool = \"p\"";
    let error = webrtc(stream).expect_err("a clash");
    assert!(error.contains("a stream already has 0.0.0.0:53"), "{error}");
    let https = "listen = \"10.0.0.1:443\"\n[[certificates]]\nname = \"a\"\n\
                 certificate = \"a.pem\"\nkey = \"a.key\"\n[[listeners]]\naddress = \"HERE\"\n\
                 tls = { certificates = [\"a\"] }\n[[virtual_servers]]\nname = \"w\"\n\
                 listen = \"HERE\"\nroutes = [{ path = \"/\", pool = \"p\" }]";
    assert!(webrtc(&https.replace("HERE", "10.0.0.1:443")).is_ok());
    let error = webrtc(&https.replace("HERE", "0.0.0.0:443")).expect_err("a clash");
    assert!(error.contains("HTTP/3 already has"), "{error}");
  }

  #[test]
  fn a_relay_is_on_an_address_of_a_virtual_server() {
    let relay = |listen: &str, urls: &str| {
      webrtc(&format!(
        "listen = \"10.0.0.1:443\"\nrelay = {{ listen = \"{listen}\", urls = \"{urls}\" }}"
      ))
    };
    let url = "turn:calls.example.com:80?transport=tcp";
    let good = relay("127.0.0.1:80", url).expect("a config");
    assert_eq!(good.relay.expect("a relay").urls, [url]);
    let error = relay("127.0.0.1:81", url).expect_err("nobody there");
    assert!(error.contains("no virtual server listens"), "{error}");
    for url in ["", "https://x", "turn:x", "turn:x>;a?transport=tcp"] {
      let error = relay("127.0.0.1:80", url).expect_err(url);
      assert!(error.contains("urls are such as"), "{error}");
    }
  }

  #[test]
  fn names_and_limits_make_sense() {
    let start = "listen = \"10.0.0.1:443\"";
    for (rest, words) in [
      ("calls = 0", "calls must be above 0"),
      ("paths_per_call = 0", "above 0"),
      ("silence_seconds = 0", "above 0"),
      (
        "[[webrtc]]\nname = \"calls\"\nlisten = \"10.0.0.1:444\"",
        "are named calls",
      ),
      (
        "[[webrtc]]\nname = \"b\"\nlisten = \"10.0.0.1:443\"",
        "another webrtc already",
      ),
    ] {
      let error = webrtc(&format!("{start}\n{rest}")).expect_err(rest);
      assert!(error.contains(words), "{error}");
    }
    let other = START.replace("webrtc = \"calls\"", "webrtc = \"other\"");
    let error = Config::parse(&format!("{other}{start}")).expect_err("no such one");
    assert!(
      error.to_string().contains("no webrtc named other"),
      "{error}"
    );
  }
}
