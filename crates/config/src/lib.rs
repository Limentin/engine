//! The config: its file format, and the checks that turn it into something the gateway can trust.
//! A [`Config`] that exists is valid.

mod check;
mod file;

use std::net::SocketAddr;
use std::time::Duration;

use http::uri::Authority;
use limentin_base::Name;

pub use check::ConfigError;

/// A whole config, checked.
#[derive(Clone, Debug)]
pub struct Config {
  pub virtual_servers: Vec<VirtualServer>,
  pub pools: Vec<Pool>,
  pub limits: Limits,
}

/// An address and host names, and what to do with the requests for them.
#[derive(Clone, Debug)]
pub struct VirtualServer {
  pub name: Name,
  pub listen: SocketAddr,
  /// Empty: every host that no other virtual server on this address names.
  pub hosts: Vec<HostPattern>,
  pub routes: Vec<Route>,
}

/// Lowercase, without a port.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum HostPattern {
  /// `example.com`
  Exact(String),
  /// `*.example.com`, kept as `.example.com`. It doesn't match `example.com` itself.
  Below(String),
}

#[derive(Clone, Debug)]
pub struct Route {
  /// Starts with a slash and doesn't end with one, except `/` itself.
  pub path: String,
  pub pool: Name,
  /// The backend gets the path without `path` in front.
  pub strip_prefix: bool,
}

#[derive(Clone, Debug)]
pub struct Pool {
  pub name: Name,
  /// At least one, each with a port.
  pub servers: Vec<Authority>,
}

#[derive(Clone, Debug)]
pub struct Limits {
  /// Client connections open at the same time. More of them wait.
  pub connections: usize,
  /// For a client to send the head of a request.
  pub header_timeout: Duration,
  /// To connect to a backend.
  pub connect_timeout: Duration,
  /// Without any progress, in either direction.
  pub idle_timeout: Duration,
  /// For open requests to finish when the gateway stops.
  pub shutdown_timeout: Duration,
}

impl Config {
  /// # Errors
  /// Says what is wrong, and where, in words for the person who wrote the file.
  pub fn parse(text: &str) -> Result<Self, ConfigError> {
    check::check(toml::from_str(text).map_err(|error| ConfigError(error.to_string()))?)
  }
}
