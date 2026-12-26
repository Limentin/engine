use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use http::uri::Authority;
use limentin_base::Name;

use crate::{Config, HostPattern, Limits, Pool, Route, VirtualServer, file};

/// What is wrong with a config.
#[derive(Debug, Eq, PartialEq)]
pub struct ConfigError(pub(crate) String);

impl fmt::Display for ConfigError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl std::error::Error for ConfigError {}

type Result<T> = std::result::Result<T, ConfigError>;

fn wrong<T>(message: String) -> Result<T> {
  Err(ConfigError(message))
}

pub fn check(file: file::File) -> Result<Config> {
  if file.virtual_servers.is_empty() {
    return wrong("the config needs at least one virtual server".to_owned());
  }

  let mut pool_names = HashSet::new();
  let mut pools = Vec::new();
  for pool in file.pools {
    let pool = check_pool(pool)?;
    if !pool_names.insert(pool.name.clone()) {
      return wrong(format!("two pools are named {}", pool.name));
    }
    pools.push(pool);
  }

  let mut names = HashSet::new();
  let mut taken = HashSet::new();
  let mut virtual_servers = Vec::new();
  for server in file.virtual_servers {
    let server = check_virtual_server(server, &pool_names)?;
    if !names.insert(server.name.clone()) {
      return wrong(format!("two virtual servers are named {}", server.name));
    }
    // `None` stands for "every other host", which only one of them can answer for.
    let hosts: Vec<Option<HostPattern>> = if server.hosts.is_empty() {
      vec![None]
    } else {
      server.hosts.iter().cloned().map(Some).collect()
    };
    for host in hosts {
      if !taken.insert((server.listen, host)) {
        return wrong(format!(
          "virtual server {}: another one, or itself, already has one of its hosts on {}",
          server.name, server.listen
        ));
      }
    }
    virtual_servers.push(server);
  }

  Ok(Config {
    virtual_servers,
    pools,
    limits: check_limits(&file.limits)?,
  })
}

fn check_name(what: &str, text: &str) -> Result<Name> {
  Name::try_from(text).or_else(|error| wrong(format!("{what} {text:?}: {error}")))
}

fn check_pool(pool: file::Pool) -> Result<Pool> {
  let name = check_name("pool", &pool.name)?;
  if pool.servers.is_empty() {
    return wrong(format!("pool {name}: it needs at least one server"));
  }
  let mut servers = Vec::new();
  for text in pool.servers {
    match text.parse::<Authority>() {
      Ok(server) if server.port_u16().is_some_and(|port| port > 0) && !text.contains('@') => {
        servers.push(server);
      }
      _ => {
        return wrong(format!(
          "pool {name}: {text:?} is not a server, write host:port"
        ));
      }
    }
  }
  Ok(Pool { name, servers })
}

fn check_virtual_server(
  server: file::VirtualServer,
  pools: &HashSet<Name>,
) -> Result<VirtualServer> {
  let name = check_name("virtual server", &server.name)?;
  let Ok(listen) = server.listen.parse() else {
    return wrong(format!(
      "virtual server {name}: {:?} is not an address to listen on, write for example 0.0.0.0:80",
      server.listen
    ));
  };
  let mut hosts = Vec::new();
  for host in &server.hosts {
    let Some(pattern) = check_host(host) else {
      return wrong(format!(
        "virtual server {name}: {host:?} is not a host, write example.com or *.example.com, \
         without a port"
      ));
    };
    hosts.push(pattern);
  }
  if server.routes.is_empty() {
    return wrong(format!(
      "virtual server {name}: it needs at least one route"
    ));
  }
  let mut paths = HashSet::new();
  let mut routes = Vec::new();
  for route in server.routes {
    let pool = check_name("pool", &route.pool)?;
    if !pools.contains(&pool) {
      return wrong(format!(
        "virtual server {name}: there is no pool named {pool}"
      ));
    }
    let path = check_path(&name, &route.path)?;
    if !paths.insert(path.clone()) {
      return wrong(format!(
        "virtual server {name}: two routes have the path {path}"
      ));
    }
    routes.push(Route {
      path,
      pool,
      strip_prefix: route.strip_prefix,
    });
  }
  Ok(VirtualServer {
    name,
    listen,
    hosts,
    routes,
  })
}

fn check_host(text: &str) -> Option<HostPattern> {
  let text = text.to_ascii_lowercase();
  let (below, name) = match text.strip_prefix("*.") {
    Some(name) => (true, name),
    None => (false, text.as_str()),
  };
  let label = |label: &str| {
    !label.is_empty()
      && label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
  };
  let is_ipv6 = !below
    && name
      .strip_prefix('[')
      .and_then(|rest| rest.strip_suffix(']'))
      .is_some_and(|address| address.parse::<std::net::Ipv6Addr>().is_ok());
  if !is_ipv6 && !name.split('.').all(label) {
    return None;
  }
  Some(if below {
    HostPattern::Below(format!(".{name}"))
  } else {
    HostPattern::Exact(text)
  })
}

fn check_path(server: &Name, text: &str) -> Result<String> {
  let plain = |b: u8| b.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(&b);
  let segments_fine = !text
    .split('/')
    .any(|segment| segment == "." || segment == "..");
  if !text.starts_with('/') || text.contains("//") || !text.bytes().all(plain) || !segments_fine {
    return wrong(format!(
      "virtual server {server}: {text:?} is not a path, write for example /api, without %, ? or .."
    ));
  }
  if text == "/" {
    return Ok(text.to_owned());
  }
  // `/api` and `/api/` mean the same.
  Ok(text.trim_end_matches('/').to_owned())
}

fn check_limits(limits: &file::Limits) -> Result<Limits> {
  let above_zero = |name: &str, value: u32| {
    if value == 0 {
      wrong(format!("limits: {name} must be above 0"))
    } else {
      Ok(value)
    }
  };
  let seconds = |name: &str, value: u32| {
    above_zero(name, value).map(|value| Duration::from_secs(u64::from(value)))
  };
  Ok(Limits {
    connections: usize::try_from(above_zero("connections", limits.connections)?)
      .or_else(|_| wrong("limits: connections is too large".to_owned()))?,
    header_timeout: seconds("header_timeout_seconds", limits.header_timeout_seconds)?,
    connect_timeout: seconds("connect_timeout_seconds", limits.connect_timeout_seconds)?,
    idle_timeout: seconds("idle_timeout_seconds", limits.idle_timeout_seconds)?,
    shutdown_timeout: seconds("shutdown_timeout_seconds", limits.shutdown_timeout_seconds)?,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  const GOOD: &str = r#"
    [[virtual_servers]]
    name = "web"
    listen = "127.0.0.1:8080"
    hosts = ["Example.com", "*.example.com"]
    routes = [{ path = "/api/", pool = "app", strip_prefix = true }, { path = "/", pool = "app" }]

    [[pools]]
    name = "app"
    servers = ["127.0.0.1:9000", "app.internal:9000"]
  "#;

  /// The good config with one change must be refused, with these words in the message.
  fn refused(from: &str, to: &str, words: &str) {
    assert!(GOOD.contains(from), "{from:?} is not in the good config");
    let error = Config::parse(&GOOD.replace(from, to))
      .expect_err("a refusal")
      .to_string();
    assert!(error.contains(words), "{error:?} doesn't say {words:?}");
  }

  #[test]
  fn reads_a_good_config() {
    let config = Config::parse(GOOD).expect("a good config");
    let server = &config.virtual_servers[0];
    assert_eq!(
      server.hosts,
      [
        HostPattern::Exact("example.com".into()),
        HostPattern::Below(".example.com".into())
      ]
    );
    assert_eq!(server.routes[0].path, "/api");
    assert_eq!(config.pools[0].servers.len(), 2);
    assert_eq!(config.limits.connections, 10_000);
  }

  #[test]
  fn refuses_what_it_does_not_know() {
    refused("strip_prefix", "strip_prefx", "strip_prefx");
  }

  #[test]
  fn refuses_a_route_to_no_pool() {
    refused("name = \"app\"", "name = \"other\"", "no pool named app");
  }

  #[test]
  fn refuses_servers_without_a_port_or_with_a_user() {
    refused("app.internal:9000", "app.internal", "write host:port");
    refused(
      "app.internal:9000",
      "me@app.internal:9000",
      "write host:port",
    );
    refused(
      "[\"127.0.0.1:9000\", \"app.internal:9000\"]",
      "[]",
      "at least one server",
    );
  }

  #[test]
  fn refuses_bad_hosts() {
    refused("Example.com", "example.com:80", "is not a host");
    refused("Example.com", "a.*.com", "is not a host");
    refused("Example.com", "", "is not a host");
  }

  #[test]
  fn refuses_the_same_host_twice() {
    refused(
      "\"*.example.com\"",
      "\"EXAMPLE.com\"",
      "already has one of its hosts",
    );
  }

  #[test]
  fn refuses_paths_that_requests_can_not_have() {
    for path in ["api", "/a/../b", "/a%2fb", "/a?b", "//a"] {
      refused("/api/", path, "is not a path");
    }
  }

  #[test]
  fn refuses_the_same_path_twice() {
    refused("path = \"/\"", "path = \"/api\"", "two routes");
  }

  #[test]
  fn refuses_limits_of_zero() {
    let text = format!("{GOOD}\n[limits]\nidle_timeout_seconds = 0");
    let error = Config::parse(&text).expect_err("a refusal").to_string();
    assert_eq!(error, "limits: idle_timeout_seconds must be above 0");
  }
}
