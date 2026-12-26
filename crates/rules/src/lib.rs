//! Which route a request takes, and what its path becomes on the way.

mod split;
mod table;

pub use split::choose_part;
pub use table::{TableChange, Tables};

use std::net::SocketAddr;

use http::uri::PathAndQuery;
use limentin_config::{HostPattern, Protocol, Route, Stream, VirtualServer};

/// The virtual server for a host: an exact name first, then the longest `*.` pattern, then the
/// virtual server that takes every host.
#[must_use]
pub fn select_virtual_server<'a>(
  servers: &'a [VirtualServer],
  listen: SocketAddr,
  host: &str,
) -> Option<&'a VirtualServer> {
  servers
    .iter()
    .filter(|server| server.enabled && server.listen.contains(&listen))
    .filter_map(|server| closeness(&server.hosts, host).map(|closeness| (closeness, server)))
    .max_by_key(|(closeness, _)| *closeness)
    .map(|(_, server)| server)
}

/// The stream for a connection or a session, by the same rules. Without TLS there is no host.
#[must_use]
pub fn select_stream<'a>(
  streams: &'a [Stream],
  protocol: Protocol,
  listen: SocketAddr,
  host: Option<&str>,
) -> Option<&'a Stream> {
  streams
    .iter()
    .filter(|stream| stream.enabled && stream.protocol == protocol)
    .filter(|stream| stream.listen.contains(&listen))
    .filter_map(|stream| {
      let closeness = closeness(&stream.hosts, host.unwrap_or_default())?;
      Some((closeness, stream))
    })
    .max_by_key(|(closeness, _)| *closeness)
    .map(|(_, stream)| stream)
}

fn closeness(hosts: &[HostPattern], host: &str) -> Option<usize> {
  if hosts.is_empty() {
    return Some(0);
  }
  let of_pattern = |pattern: &HostPattern| match pattern {
    HostPattern::Exact(name) => (name == host).then_some(usize::MAX),
    HostPattern::Below(end) => (host.len() > end.len() && host.ends_with(end)).then_some(end.len()),
  };
  hosts.iter().filter_map(of_pattern).max()
}

/// The route for exactly this path, or else the one with the longest path. `/api` covers `/api` and
/// `/api/x`, not `/apix`.
#[must_use]
pub fn select_route<'a>(server: &'a VirtualServer, path: &str) -> Option<&'a Route> {
  server
    .routes
    .iter()
    .filter(|route| {
      if route.exact {
        route.path == path
      } else {
        below(&route.path, path).is_some()
      }
    })
    .max_by_key(|route| (route.exact, route.path.len()))
}

/// What is left of `path` below `prefix`: empty, or something that starts with a slash.
fn below<'a>(prefix: &str, path: &'a str) -> Option<&'a str> {
  if prefix == "/" {
    return Some(path);
  }
  path
    .strip_prefix(prefix)
    .filter(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The path and query for the backend. `None` if the result isn't valid, which the caller refuses.
#[must_use]
pub fn path_for_backend(route: &Route, path: &str, query: Option<&str>) -> Option<PathAndQuery> {
  let path = if route.strip_prefix {
    below(&route.path, path)?
  } else {
    path
  };
  let path = if path.is_empty() { "/" } else { path };
  match query {
    Some(query) => format!("{path}?{query}").try_into().ok(),
    None => path.try_into().ok(),
  }
}

#[cfg(test)]
mod tests {
  use limentin_config::Config;

  use super::*;

  fn config() -> Config {
    Config::parse(
      r#"
      [[virtual_servers]]
      name = "any"
      listen = "127.0.0.1:80"
      routes = [{ path = "/", pool = "p" }]

      [[virtual_servers]]
      name = "exact"
      listen = "127.0.0.1:80"
      hosts = ["a.example.com"]
      routes = [{ path = "/api", pool = "p", strip_prefix = true }, { path = "/api/v2", pool = "p" }]

      [[virtual_servers]]
      name = "below"
      listen = "127.0.0.1:80"
      hosts = ["*.example.com"]
      routes = [{ path = "/", pool = "p" }]

      [[virtual_servers]]
      name = "other-port"
      listen = "127.0.0.1:81"
      hosts = ["b.org"]
      routes = [{ path = "/", pool = "p" }]

      [[pools]]
      name = "p"
      servers = ["127.0.0.1:1"]
      "#,
    )
    .expect("a good config")
  }

  fn server_for(host: &str, port: u16) -> Option<String> {
    let listen = SocketAddr::from(([127, 0, 0, 1], port));
    select_virtual_server(&config().virtual_servers, listen, host).map(|s| s.name.to_string())
  }

  #[test]
  fn the_closest_host_wins() {
    assert_eq!(server_for("a.example.com", 80).as_deref(), Some("exact"));
    assert_eq!(server_for("b.example.com", 80).as_deref(), Some("below"));
    assert_eq!(server_for("example.com", 80).as_deref(), Some("any"));
    assert_eq!(server_for("evilexample.com", 80).as_deref(), Some("any"));
  }

  #[test]
  fn an_address_only_answers_for_its_own_hosts() {
    assert_eq!(server_for("b.org", 81).as_deref(), Some("other-port"));
    assert_eq!(server_for("a.example.com", 81), None);
  }

  #[test]
  fn the_longest_path_wins_and_stops_at_a_slash() {
    let config = config();
    let server = &config.virtual_servers[1];
    let path = |path| select_route(server, path).map(|route| route.path.as_str());
    assert_eq!(path("/api"), Some("/api"));
    assert_eq!(path("/api/v1"), Some("/api"));
    assert_eq!(path("/api/v2/x"), Some("/api/v2"));
    assert_eq!(path("/apix"), None);
    assert_eq!(path("/"), None);
  }

  #[test]
  fn an_exact_path_wins_and_covers_nothing_else() {
    let text = r#"
      [[virtual_servers]]
      name = "v"
      listen = "127.0.0.1:80"
      routes = [
        { path = "/a", pool = "p" },
        { path = "/a", pool = "p", exact = true },
        { path = "/a/", pool = "p", exact = true },
        { path = "/b", pool = "p", exact = true },
      ]
      [[pools]]
      name = "p"
      servers = ["127.0.0.1:1"]
    "#;
    let config = Config::parse(text).expect("a config");
    let server = &config.virtual_servers[0];
    let select = |path| select_route(server, path).map(|route| (route.path.as_str(), route.exact));
    assert_eq!(select("/a"), Some(("/a", true)));
    assert_eq!(select("/a/"), Some(("/a/", true)));
    assert_eq!(select("/a/x"), Some(("/a", false)));
    assert_eq!(select("/b"), Some(("/b", true)));
    assert_eq!(select("/b/x"), None);
  }

  #[test]
  fn strips_the_prefix_and_keeps_the_query() {
    let config = config();
    let [strip, keep] = &config.virtual_servers[1].routes[..] else {
      panic!("two routes")
    };
    let to = |route, path, query| path_for_backend(route, path, query).map(|path| path.to_string());
    assert_eq!(
      to(strip, "/api/users", Some("a=1")).as_deref(),
      Some("/users?a=1")
    );
    assert_eq!(to(strip, "/api", None).as_deref(), Some("/"));
    assert_eq!(to(strip, "/api", Some("a")).as_deref(), Some("/?a"));
    assert_eq!(to(keep, "/api/v2", None).as_deref(), Some("/api/v2"));
  }

  #[test]
  fn a_stream_is_chosen_by_protocol_address_and_host() {
    let stream = |name: &str, more: &str| {
      format!("[[streams]]\nname = \"{name}\"\npool = \"p\"\nlisten = \"127.0.0.1:53\"\n{more}\n")
    };
    let text = [
      stream("udp", "protocol = \"udp\""),
      stream("exact", "hosts = [\"a.b.com\"]\npass_tls = true"),
      stream("below", "hosts = [\"*.b.com\"]\npass_tls = true"),
      stream("rest", "pass_tls = true"),
      "[[pools]]\nname = \"p\"\nservers = [\"127.0.0.1:1\"]".to_owned(),
    ];
    let config = Config::parse(&text.concat()).expect("a config");
    let listen = "127.0.0.1:53".parse().expect("an address");
    let select = |protocol, host| {
      select_stream(&config.streams, protocol, listen, host).map(|stream| stream.name.as_str())
    };
    assert_eq!(select(Protocol::Udp, None), Some("udp"));
    assert_eq!(select(Protocol::Tcp, Some("a.b.com")), Some("exact"));
    assert_eq!(select(Protocol::Tcp, Some("x.b.com")), Some("below"));
    assert_eq!(select(Protocol::Tcp, Some("c.com")), Some("rest"));
    assert_eq!(select(Protocol::Tcp, None), Some("rest"));
  }
}
