//! The config: its file format, and the checks that turn it into something the gateway can trust.
//! A [`Config`] that exists is valid.

mod check;
mod file;
mod network;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use http::uri::{Authority, PathAndQuery};
use http::{HeaderName, HeaderValue, StatusCode};
use limentin_base::Name;

pub use check::ConfigError;
pub use network::Network;

/// A whole config, checked.
#[derive(Clone, Debug)]
pub struct Config {
  pub virtual_servers: Vec<VirtualServer>,
  pub pools: Vec<Pool>,
  /// One for every address that an enabled virtual server listens on.
  pub listeners: Vec<Listener>,
  /// Who may say, in a header or with the PROXY protocol, which client it speaks for.
  pub trusted_proxies: Vec<Network>,
  pub limits: Limits,
  /// Where the config API listens. Without it there is none.
  pub admin_socket: Option<PathBuf>,
  /// Signs sticky cookies. Without it, the cookies of one run mean nothing to the next.
  pub cookie_secret_file: Option<PathBuf>,
}

/// Addresses and host names, and what to do with the requests for them.
#[derive(Clone, Debug)]
pub struct VirtualServer {
  pub name: Name,
  /// At least one.
  pub listen: Vec<SocketAddr>,
  pub enabled: bool,
  /// Empty: every host that no other virtual server on this address names.
  pub hosts: Vec<HostPattern>,
  pub routes: Vec<Route>,
  /// Requests at the same time. More get status 503.
  pub concurrent_requests: Option<usize>,
  /// More get status 429.
  pub requests_per_second: Option<u32>,
  /// The answer when no server of a pool can take the request.
  pub unavailable: Unavailable,
}

#[derive(Clone, Debug)]
pub struct Unavailable {
  pub status: StatusCode,
  pub text: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Listener {
  pub address: SocketAddr,
  /// Every connection must start with a PROXY protocol header from a trusted proxy.
  pub proxy_protocol: bool,
  pub backlog: u32,
  pub keepalive: bool,
  pub receive_buffer: Option<u32>,
  pub send_buffer: Option<u32>,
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
  /// At least one.
  pub servers: Vec<Server>,
  pub balance: Balance,
  pub sticky: Option<Sticky>,
  pub health: Option<Health>,
  pub passive: Passive,
  pub retry: Retry,
  pub queue: Option<Queue>,
  /// The time in which a server that came back works up to its full share.
  pub slow_start: Duration,
  /// With fewer usable servers in the first group, the next group joins in.
  pub min_available: usize,
  pub send_proxy_protocol: Option<ProxyProtocol>,
  /// How often the names of servers are looked up again.
  pub resolve_every: Duration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Server {
  /// Always with a port.
  pub address: Authority,
  /// 1 to 1000.
  pub weight: u32,
  /// Servers of group 0 work first, the others wait until they are needed.
  pub group: u32,
  /// Requests at the same time.
  pub connections: Option<usize>,
  pub state: ServerState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerState {
  Enabled,
  /// Only clients that already belong to it.
  Drain,
  /// Nobody. Open requests still finish.
  Offline,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Balance {
  RoundRobin,
  LeastConnections,
  LeastTime,
  /// The less busy one of two servers picked at random.
  Random,
  Hash(Key),
}

/// What tells clients apart.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Key {
  Client,
  Path,
  Header(HeaderName),
  Cookie(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sticky {
  pub by: StickyBy,
  /// For our own cookie, its age. For a table, how long an unused entry stays.
  pub lifetime: Option<Duration>,
  /// When the server of a client is down: refuse, instead of another server.
  pub refuse_when_down: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StickyBy {
  /// A cookie that the gateway sets.
  OwnCookie(String),
  /// A table of which client went where.
  Table { key: Key, entries: usize },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Health {
  /// Without it, a server that accepts a connection is healthy.
  pub http: Option<HealthRequest>,
  pub interval: Duration,
  pub timeout: Duration,
  /// Good checks in a row before a server that was down is used again.
  pub rise: u32,
  /// Bad checks in a row before a server is down.
  pub fall: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HealthRequest {
  pub path: PathAndQuery,
  pub host: Option<HeaderValue>,
  pub statuses: (u16, u16),
}

/// What real requests say about a server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Passive {
  /// In a row, before the server gets a pause. 0: never.
  pub failures: u32,
  pub pause: Duration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Retry {
  /// Servers to try, the first one included.
  pub attempts: u32,
  /// No new try after this time.
  pub within: Duration,
  /// Answers that count as a failure of the server, for requests that may be repeated.
  pub statuses: Vec<StatusCode>,
}

/// Requests that wait when every server is at its limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Queue {
  pub length: usize,
  pub timeout: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyProtocol {
  V1,
  V2,
}

#[derive(Clone, Debug, Eq, PartialEq)]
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
