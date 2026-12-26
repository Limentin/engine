use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;

use crate::check::{Result, above_zero, count, seconds, wrong};
use crate::check_health::read_hex;
use crate::{
  Http3, Listener, Pool, PoolHttp3, Quic, ServerId, UdpListener, VirtualServer, WebTransport, file,
  is_behind,
};

/// The shortest random part of a connection id, in bytes, and the longest id without its first
/// byte.
const SHORTEST_NONCE: usize = 4;
const LONGEST_ID: usize = 16;
/// The value 7 is for ids that no load balancer can read.
const LARGEST_ROTATION: u8 = 6;
/// Streams that each side of a session may have open.
const MOST_STREAMS: usize = 128;

pub fn check_quic(quic: file::Quic) -> Result<Quic> {
  let always_check_address = match quic.address_check.as_str() {
    "always" => true,
    "under-load" => false,
    other => {
      return wrong(format!(
        "quic: address_check is always or under-load, not {other:?}"
      ));
    }
  };
  let key = match quic.server_id_key.as_deref() {
    None => None,
    Some(text) => match read_hex(text).and_then(|key| <[u8; 16]>::try_from(key).ok()) {
      Some(key) => Some(key),
      None => return wrong("quic: server_id_key is 32 digits in hex".to_owned()),
    },
  };
  let server_id = match quic.server_id.as_deref() {
    None if key.is_some() => {
      return wrong("quic: server_id_key needs a server_id".to_owned());
    }
    None => None,
    Some(text) => {
      let fits = |id: &Vec<u8>| (1..=LONGEST_ID - SHORTEST_NONCE).contains(&id.len());
      let Some(id) = read_hex(text).filter(fits) else {
        return wrong(format!(
          "quic: server_id is 2 to {} digits in hex, always two for a byte",
          2 * (LONGEST_ID - SHORTEST_NONCE)
        ));
      };
      if quic.server_id_rotation > LARGEST_ROTATION {
        return wrong(format!(
          "quic: server_id_rotation is from 0 to {LARGEST_ROTATION}"
        ));
      }
      Some(ServerId {
        id,
        key,
        rotation: quic.server_id_rotation,
      })
    }
  };
  Ok(Quic {
    always_check_address,
    connections_per_client: count("quic: connections_per_client", quic.connections_per_client)?,
    server_id,
    debug_folder: quic.debug_folder.map(PathBuf::from),
  })
}

pub fn check_pool_http3(what: &str, http3: &file::PoolHttp3) -> Result<PoolHttp3> {
  match http3 {
    file::PoolHttp3::Switch(false) => Ok(PoolHttp3::Off),
    file::PoolHttp3::Switch(true) => Ok(PoolHttp3::Preferred),
    file::PoolHttp3::Word(word) if word == "only" => Ok(PoolHttp3::Only),
    file::PoolHttp3::Word(word) => wrong(format!(
      "{what}: http3 is true, false or \"only\", not {word:?}"
    )),
  }
}

/// The limits of `WebTransport` sessions on one route.
pub fn check_webtransport(
  place: &str,
  written: &file::WebTransport,
) -> Result<Option<WebTransport>> {
  let usual = file::SessionLimits::default();
  let limits = match written {
    file::WebTransport::Switch(false) => return Ok(None),
    file::WebTransport::Switch(true) => &usual,
    file::WebTransport::Limits(limits) => limits,
  };
  let what = |name: &str| format!("{place}: webtransport: {name}");
  let streams = count(&what("streams"), limits.streams)?;
  if streams > MOST_STREAMS {
    return wrong(format!("{} is at most {MOST_STREAMS}", what("streams")));
  }
  let rate = limits.datagrams_per_second;
  let rate = rate.map(|most| above_zero(&what("datagrams_per_second"), most));
  let lifetime = limits.lifetime_seconds;
  let lifetime = lifetime.map(|time| seconds(&what("lifetime_seconds"), time));
  Ok(Some(WebTransport {
    streams,
    datagrams_per_second: rate.transpose()?,
    idle: seconds(&what("idle_seconds"), limits.idle_seconds)?,
    lifetime: lifetime.transpose()?,
  }))
}

/// Sessions need HTTP/3 on both sides of the gateway.
pub fn check_sessions(
  virtual_servers: &[VirtualServer],
  listeners: &[Listener],
  pools: &[Pool],
) -> Result<()> {
  for server in virtual_servers {
    let mut routes = server.routes.iter();
    let Some(route) = routes.find(|route| route.webtransport.is_some()) else {
      continue;
    };
    let mut listeners = listeners.iter();
    let has_http3 = listeners
      .any(|listener| server.listen.contains(&listener.address) && listener.http3 != Http3::Off);
    if server.enabled && !has_http3 {
      return wrong(format!(
        "virtual server {}: route {}: webtransport needs an address with http3",
        server.name, route.path
      ));
    }
    let routes = server.routes.iter();
    for route in routes.filter(|route| route.webtransport.is_some()) {
      // A rule can still choose another one, and then the client hears about it.
      let mut pools = pools.iter();
      let pool = pools.find(|pool| Some(&pool.name) == route.pool.as_ref());
      if let Some(pool) = pool.filter(|pool| pool.http3 == PoolHttp3::Off) {
        return wrong(format!(
          "virtual server {}: route {}: webtransport needs http3 in the pool {}",
          server.name, route.path, pool.name
        ));
      }
    }
  }
  Ok(())
}

/// Turns HTTP/3 off where nobody asked for it and it can't work, and says why where somebody did.
/// `of_http` are the addresses with something that speaks HTTP.
pub fn check_http3(
  listeners: &mut [Listener],
  of_http: &HashSet<SocketAddr>,
  udp: &[UdpListener],
) -> Result<()> {
  let overlap = |one: SocketAddr, other: SocketAddr| {
    one.port() != 0
      && (one == other
        || is_behind(one, std::iter::once(other))
        || is_behind(other, std::iter::once(one)))
  };
  for listener in listeners {
    let address = listener.address;
    let has_http = of_http.contains(&address);
    let problem = match &listener.tls {
      None => Some("needs tls".to_owned()),
      Some(_) if listener.proxy_protocol => {
        Some("can't be used with proxy_protocol, which is only for TCP".to_owned())
      }
      Some(_) if !has_http => Some("needs a virtual server or a forward proxy there".to_owned()),
      Some(_) => {
        let mut udp = udp.iter().map(|udp| udp.address);
        let taken = udp.find(|other| overlap(address, *other));
        taken.map(|other| format!("needs UDP, but a stream has {other}"))
      }
    };
    if let Some(problem) = problem {
      if listener.http3 == Http3::On {
        return wrong(format!("listener {address}: http3 {problem}"));
      }
      listener.http3 = Http3::Off;
    }
    let Some(tls) = listener.tls.as_ref().filter(|tls| tls.early_data) else {
      continue;
    };
    if listener.http3 == Http3::Off {
      return wrong(format!(
        "listener {address}: early_data needs http3, over TCP it doesn't work"
      ));
    }
    if tls.client_certificates.is_some() {
      return wrong(format!(
        "listener {address}: early_data comes before a client can prove itself, so it doesn't go \
         with client_certificates"
      ));
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use crate::{Config, Http3, ServerId};

  const TLS: &str = r#"
    [[certificates]]
    name = "a"
    certificate = "a.pem"
    key = "a.key"
    [[listeners]]
    address = "0.0.0.0:443"
    tls = { certificates = ["a"] }
    [[virtual_servers]]
    name = "v"
    listen = "0.0.0.0:443"
    routes = [{ path = "/", pool = "p" }]
    [[pools]]
    name = "p"
    servers = ["127.0.0.1:1"]
  "#;

  fn http3(text: &str) -> Result<Http3, String> {
    let config = Config::parse(text).map_err(|error| error.to_string())?;
    let listener = config.listeners.first().expect("a listener");
    Ok(listener.http3)
  }

  #[test]
  fn https_comes_with_http3_where_it_can() {
    assert_eq!(http3(TLS), Ok(Http3::IfPossible));
    let asked = TLS.replace("tls =", "http3 = true\ntls =");
    assert_eq!(http3(&asked), Ok(Http3::On));
    let not_wanted = TLS.replace("tls =", "http3 = false\ntls =");
    assert_eq!(http3(&not_wanted), Ok(Http3::Off));

    let stream = "[[streams]]\nname = \"s\"\nprotocol = \"udp\"\nlisten = \"127.0.0.1:443\"\n\
                  pool = \"p\"";
    assert_eq!(http3(&format!("{TLS}{stream}")), Ok(Http3::Off));
    let error = http3(&format!("{asked}{stream}")).expect_err("a clash");
    assert!(error.contains("a stream has 127.0.0.1:443"), "{error}");

    let proxied = asked.replace("tls =", "proxy_protocol = true\ntls =");
    let proxied = format!("trusted_proxies = [\"10.0.0.0/8\"]\n{proxied}");
    let error = http3(&proxied).expect_err("only TCP");
    assert!(error.contains("only for TCP"), "{error}");
    let plain = asked.replace("tls = { certificates = [\"a\"] }", "");
    let error = http3(&plain).expect_err("no TLS");
    assert!(error.contains("needs tls"), "{error}");
  }

  #[test]
  fn sessions_need_http3_on_both_sides() {
    let config = |text: &str| Config::parse(text).map_err(|error| error.to_string());
    let route = "pool = \"p\", webtransport = true }";
    let text = TLS.replace("pool = \"p\" }", route);
    let error = config(&text).expect_err("no HTTP/3 to the servers");
    assert!(error.contains("needs http3 in the pool p"), "{error}");
    let text = format!("{text}http3 = true\ntls = {{ authorities = \"a.pem\" }}");
    let known = config(&text).expect("a config");
    let route = known.virtual_servers[0].routes[0].webtransport;
    let route = route.expect("sessions");
    assert_eq!((route.streams, route.idle.as_secs()), (100, 600));
    let error = config(&text.replace("tls = { cert", "http3 = false\ntls = { cert"));
    let error = error.expect_err("no HTTP/3 to the clients");
    assert!(error.contains("needs an address with http3"), "{error}");
    for (limits, words) in [
      ("{ streams = 0 }", "streams must be above 0"),
      ("{ streams = 129 }", "at most 128"),
      ("{ datagrams_per_second = 0 }", "above 0"),
      ("{ idle_seconds = 0 }", "above 0"),
    ] {
      let text = text.replace("webtransport = true", &format!("webtransport = {limits}"));
      let error = config(&text).expect_err(limits);
      assert!(error.contains(words), "{error}");
    }
  }

  #[test]
  fn early_data_only_where_it_is_safe() {
    let early = TLS.replace("[\"a\"] }", "[\"a\"], early_data = true }");
    assert!(http3(&early).is_ok());
    let error = http3(&early.replace("tls =", "http3 = false\ntls =")).expect_err("only TCP");
    assert!(error.contains("needs http3"), "{error}");
    let clients = "early_data = true, client_certificates = { authorities = \"c.pem\" }";
    let error = http3(&early.replace("early_data = true", clients)).expect_err("no proof");
    assert!(error.contains("prove itself"), "{error}");
  }

  #[test]
  fn a_server_id_leaves_room_for_chance() {
    let quic = |text: &str| {
      let config = Config::parse(&format!("{TLS}[quic]\n{text}"));
      config
        .map(|config| config.quic)
        .map_err(|error| error.to_string())
    };
    let key = "server_id_key = \"8f95f09245765f80256934e50c66207f\"";
    let good = quic(&format!(
      "server_id = \"0a0b\"\nserver_id_rotation = 2\n{key}"
    ));
    let server_id = good.expect("a good config").server_id.expect("an id");
    let ServerId { id, key, rotation } = server_id;
    assert_eq!((id, rotation, key.is_some()), (vec![10, 11], 2, true));
    for (text, words) in [
      ("server_id = \"0a0\"", "two for a byte"),
      ("server_id = \"\"", "2 to 24"),
      ("server_id = \"00112233445566778899aabbcc\"", "2 to 24"),
      ("server_id = \"0a\"\nserver_id_rotation = 7", "from 0 to 6"),
      ("server_id = \"0a\"\nserver_id_key = \"0a\"", "32 digits"),
      (
        "server_id_key = \"8f95f09245765f80256934e50c66207f\"",
        "needs a",
      ),
      ("address_check = \"never\"", "always or under-load"),
      ("connections_per_client = 0", "above 0"),
    ] {
      let error = quic(text).expect_err(text);
      assert!(error.contains(words), "{error}");
    }
  }
}
