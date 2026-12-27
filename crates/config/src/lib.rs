//! The config: its file format, and the checks that turn it into something the gateway can trust.
//! A [`Config`] that exists is valid.

mod admin;
mod ai;
mod check;
mod check_health;
mod check_observe;
mod check_quic;
mod check_stream;
mod check_webrtc;
mod cluster;
mod dns;
mod fastcgi;
mod forward;
mod mqtt;
mod observe;
mod route;
mod stream;
mod webrtc;

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use http::uri::{Authority, PathAndQuery};
use http::{HeaderName, HeaderValue, StatusCode};
use limentin_base::Name;
pub use limentin_base::{Level, Place, UnixSocket};
use limentin_config_rules::{access, cache, check_plugin, check_rule, files, filter, rule};

use limentin_config_file::{
  self as file, access as file_access, admin as file_admin, ai as file_ai, cluster as file_cluster,
  dns as file_dns, filter as file_filter, forward as file_forward, mqtt as file_mqtt,
  rule as file_rule,
};
pub use limentin_config_file::{SECRETS, schema};

pub use admin::{Admin, Role};
pub use ai::{Ai, Budget, Mcp, McpTools, Model, Most, Pattern, Picker, Price, Provider, Target};
pub use check::ConfigError;
pub use cluster::{Cluster, Members, SharedAddress};
pub use dns::{Dns, DnsAnswer, DnsCache, DnsCode, DnsName, DnsSite, DnsZone, Site};
pub use fastcgi::FastCgi;
pub use forward::{Allow, ForwardProxy, NextProxy, ProxySignIn, Transparent};
pub use limentin_config_rules::{
  Action, Algorithm, Answer, AnswerBody, AnswerCheck, Api, ApiKeys, Ask, Attacks, Bots, Buffering,
  Cache, Caching, Challenge, Coding, Compression, CookieChange, Copy, Cors, Counter,
  CredentialKind, Credentials, Disk, Exception, Fault, Fetch, Files, Filter, FilterField,
  FilterMode, GoTo, HeaderChange, Issuer, KnownBot, Levels, Limiter, LogTarget, Longer, Origin,
  Password, Period, Plugin, PluginFile, PluginKind, PluginService, Quota, Rate, Rule, RuleChoice,
  SecurityHeaders, Share, SignIn, SignedLink, Split, Table, TableKind, Timeouts, TokenKeys, Tokens,
  read_range,
};
pub use limentin_expression::{
  Condition, Field, Moment, Network, RegularExpression, Template, is_public,
};
pub use mqtt::{BrokerLogin, Mqtt, MqttGroup, SameBrokerBy};
pub use observe::{AccessLog, ErrorLog, LogFormat, REQUEST_ERROR, Sessions, Traces, Way, Writing};
pub use route::Fits;
pub use stream::{Datagrams, Protocol, StartTls, Stream, is_behind};
pub use webrtc::{Relay, WebRtc};

/// A whole config, checked.
#[derive(Clone, Debug)]
pub struct Config {
  pub virtual_servers: Vec<VirtualServer>,
  pub streams: Vec<Stream>,
  pub forward_proxies: Vec<ForwardProxy>,
  pub mqtt: Vec<Mqtt>,
  pub dns: Vec<Dns>,
  pub dns_zones: Vec<DnsZone>,
  pub sites: Vec<Site>,
  pub ai_providers: Vec<Provider>,
  pub ai: Vec<Ai>,
  pub mcp: Vec<Mcp>,
  pub pools: Vec<Pool>,
  /// One for every TCP address that an enabled virtual server, stream or forward proxy listens on.
  pub listeners: Vec<Listener>,
  /// The same for UDP.
  pub udp_listeners: Vec<UdpListener>,
  /// One for every UDP address that takes calls.
  pub webrtc: Vec<WebRtc>,
  pub quic: Quic,
  /// Those that a listener uses.
  pub certificates: Vec<Certificate>,
  pub acme: Option<Acme>,
  /// Who may say, in a header or with the PROXY protocol, which client it speaks for.
  pub trusted_proxies: Vec<Network>,
  pub limits: Limits,
  pub tables: Vec<Table>,
  pub splits: Vec<Split>,
  pub counters: Vec<Counter>,
  pub limiters: Vec<Limiter>,
  pub plugins: Vec<Plugin>,
  pub caches: Vec<Cache>,
  pub tokens: Vec<Tokens>,
  pub sign_ins: Vec<SignIn>,
  pub api_keys: Vec<ApiKeys>,
  pub credentials: Vec<Credentials>,
  pub filters: Vec<Filter>,
  pub bots: Vec<Bots>,
  pub access_logs: Vec<AccessLog>,
  pub error_logs: Vec<ErrorLog>,
  /// Where Prometheus finds the metrics.
  pub metrics: Option<SocketAddr>,
  pub traces: Option<Traces>,
  /// Where the config API listens. Without it there is none.
  pub admin_socket: Option<PathBuf>,
  pub admin: Admin,
  /// Signs sticky cookies. Without it, the cookies of one run mean nothing to the next.
  pub cookie_secret_file: Option<PathBuf>,
  pub cluster: Option<Cluster>,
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
  /// Where it takes every other host too, although it names some.
  pub default_on: Vec<SocketAddr>,
  pub routes: Vec<Route>,
  /// They run before a route is chosen.
  pub rules: Vec<Rule>,
  pub compression: Option<Compression>,
  /// The cookie that tells visitors apart. The gateway sets it for those without one.
  pub visitor_cookie: Option<String>,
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
  /// The only network interface whose connections it takes, such as `eth0`.
  pub interface: Option<String>,
  /// Every connection must start with a PROXY protocol header from a trusted proxy.
  pub proxy_protocol: bool,
  pub backlog: u32,
  pub keepalive: bool,
  pub receive_buffer: Option<u32>,
  pub send_buffer: Option<u32>,
  /// With TLS the client chooses, without it the client has to know.
  pub http2: bool,
  pub http3: Http3,
  /// The port that clients use for HTTP/3, if something in front changes it.
  pub http3_port: Option<u16>,
  /// Takes connections to any address, if the system sends them here.
  pub any_address: bool,
  pub tls: Option<Tls>,
}

/// HTTP/3 needs the same port with UDP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Http3 {
  Off,
  /// Nobody asked for it, so without the port there is none.
  IfPossible,
  On,
}

/// What all HTTP/3 connections have in common.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Quic {
  /// Every new client has to show first that it gets what we send to its address. That costs it one
  /// round trip. Otherwise it only has to when many handshakes are open.
  pub always_check_address: bool,
  /// From one address, or from one network of IPv6. More of them have to use TCP.
  pub connections_per_client: usize,
  pub server_id: Option<ServerId>,
  /// Where each connection writes what happened to it, as qlog.
  pub debug_folder: Option<PathBuf>,
}

/// Lets a load balancer in front read from every connection to which gateway it belongs, also after
/// the client changed its address (draft-ietf-quic-load-balancers).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerId {
  pub id: Vec<u8>,
  /// Hides the id from everybody else.
  pub key: Option<[u8; 16]>,
  /// Which of up to seven configurations of the load balancer this is.
  pub rotation: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpListener {
  pub address: SocketAddr,
  pub interface: Option<String>,
  pub receive_buffer: Option<u32>,
  pub send_buffer: Option<u32>,
}

/// The files of a certificate with its key, in PEM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Certificate {
  pub name: Name,
  /// The certificate, then those that lead to an authority.
  pub chain: PathBuf,
  pub key: PathBuf,
  /// An answer of the authority that says the certificate is still good, in DER.
  pub ocsp: Option<PathBuf>,
  /// Hosts for which the gateway gets the certificate by itself. Empty: somebody else writes the
  /// files.
  pub automatic: Vec<String>,
  /// Clients that ask for one of these hosts get it, whatever hosts it names itself. `None` in the
  /// list is everybody whom no other certificate serves.
  pub serve: Vec<Option<HostPattern>>,
}

/// An authority that gives out certificates automatically (RFC 8555), such as Let's Encrypt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Acme {
  /// For our account there, and the certificates.
  pub folder: PathBuf,
  /// Where the authority writes to when something is wrong, such as `mailto:me@example.com`.
  pub contact: Option<String>,
  pub directory: String,
  /// Who signs the certificate of the directory itself, in PEM, if the system doesn't know.
  pub authorities: Option<PathBuf>,
  /// Changes a DNS record, for names with a star and for gateways without port 80. It runs as
  /// `command add|remove <name> <value>`.
  pub dns_command: Option<PathBuf>,
  /// Until the world sees a new DNS record.
  pub dns_wait: Duration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tls {
  /// At least one. The client gets the one for the host it asks for, or the first.
  pub certificates: Vec<Name>,
  pub min_version: TlsVersion,
  pub post_quantum: PostQuantum,
  pub client_certificates: Option<ClientCertificates>,
  /// A client that comes back sends its first request without waiting. Only with HTTP/3.
  pub early_data: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsVersion {
  V1_2,
  V1_3,
}

/// The key exchange that also holds against a quantum computer (X25519MLKEM768).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PostQuantum {
  /// Whoever can't do it is refused.
  Required,
  Preferred,
  Off,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientCertificates {
  /// Who signs them, in PEM.
  pub authorities: PathBuf,
  /// Without it, a client may also have none.
  pub required: bool,
  /// Without it, any certificate will do, and whoever gets the request has to check it.
  pub verify: bool,
  /// Lists of certificates that no longer count, in PEM.
  pub revoked: Option<PathBuf>,
  pub post_quantum_certificates: bool,
}

/// Lowercase, without a port.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum HostPattern {
  /// `example.com`
  Exact(String),
  /// `*.example.com`, kept as `.example.com`. It doesn't match `example.com` itself.
  Below(String),
}

impl HostPattern {
  /// `None` if it is no name of a host.
  #[must_use]
  pub fn parse(text: &str) -> Option<Self> {
    check::check_host(text)
  }
}

#[derive(Clone, Debug)]
pub struct Route {
  /// How it is called in logs and messages: its path, its regular expression or its name.
  pub path: String,
  pub fits: Fits,
  /// When its path is the longest one that fits, no regular expression is tried.
  pub before_matches: bool,
  /// Clients can't ask for it. Only rules, files and answers send requests here.
  pub internal: bool,
  /// For rules and files that send requests on to it.
  pub name: Option<Name>,
  /// Without it and `files`, its rules always give the answer.
  pub pool: Option<Name>,
  /// Comes first. The pool gets what isn't there.
  pub files: Option<Arc<Files>>,
  pub rules: Vec<Rule>,
  /// The backend gets the path without `path` in front.
  pub strip_prefix: bool,
  /// Instead of the general limit: how long an answer or a WebSocket may stay silent.
  pub idle: Option<Duration>,
  /// Of the body of a request. A longer one is refused.
  pub max_request: Option<u64>,
  /// Whether the compression of the virtual server is for this route too.
  pub compression: bool,
  pub buffer: Buffering,
  /// Whether clients can open `WebTransport` sessions here.
  pub webtransport: Option<WebTransport>,
  /// Which of the [`WebRtc`] addresses takes the calls that clients and servers agree on here.
  pub webrtc: Option<Name>,
  /// Which [`Mqtt`] takes the devices that come here over a WebSocket.
  pub mqtt: Option<Name>,
  /// Whose models answer here: one of [`Ai`].
  pub ai: Option<Name>,
  /// Which [`Mcp`] looks at the calls of tools.
  pub mcp: Option<Name>,
  /// Which [`Dns`] answers the questions that come here (RFC 8484).
  pub dns: Option<Name>,
  /// Whether the config API answers here.
  pub admin: bool,
}

/// The limits of one session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WebTransport {
  /// Open at the same time, for each side that opens them.
  pub streams: usize,
  /// Of each side. More are dropped.
  pub datagrams_per_second: Option<u32>,
  /// How long nothing may move.
  pub idle: Duration,
  pub lifetime: Option<Duration>,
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
  /// Finds the limit of each server by itself.
  pub adaptive: Option<Adaptive>,
  /// Refuses a part of the requests while too many of them fail.
  pub failing: Option<Failing>,
  /// The time in which a server that came back works up to its full share.
  pub slow_start: Duration,
  /// With fewer usable servers in the first group, the next group joins in.
  pub min_available: usize,
  pub send_proxy_protocol: Option<ProxyProtocol>,
  /// With TLS the server chooses, without it the server has to understand it.
  pub http2: bool,
  pub http3: PoolHttp3,
  pub tls: Option<PoolTls>,
  /// How often the names of servers are looked up again.
  pub resolve_every: Duration,
  pub connect_timeout: Duration,
  pub keep: Keep,
  pub source: Source,
  /// Asks a small program on each server how much it can take.
  pub agent: Option<Agent>,
  /// Somebody else who chooses the server for each request.
  pub picker: Option<Picker>,
  /// The servers speak `FastCGI` and not HTTP.
  pub fastcgi: Option<Arc<FastCgi>>,
}

/// Connections of HTTP/1 to a server that stay open without a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Keep {
  /// For each server and thread.
  pub connections: usize,
  pub idle: Duration,
}

impl Default for Keep {
  fn default() -> Self {
    Self {
      connections: 256,
      idle: Duration::from_secs(30),
    }
  }
}

/// Whether the servers of a pool speak HTTP/3, on the same port number as TCP.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PoolHttp3 {
  #[default]
  Off,
  /// As long as they can be reached over UDP.
  Preferred,
  Only,
}

/// The address that the servers of a pool see.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum Source {
  /// Whatever the system chooses.
  #[default]
  System,
  /// One of these. A single address has some 28000 connections to one server at the same time.
  Own(Vec<IpAddr>),
  /// The one of the client. Answers have to find their way back through the gateway, and only
  /// Linux can do it.
  Client,
}

/// A program next to a server that says how it is doing, in the words of `HAProxy`'s agent check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Agent {
  pub port: u16,
  pub interval: Duration,
}

/// TLS between the gateway and the servers of a pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolTls {
  /// The name in the certificates. Without it, each server's own.
  pub name: Option<String>,
  /// Who signs them, in PEM. Without it, those that the system trusts.
  pub authorities: Option<PathBuf>,
  /// Other names that are just as good, instead of `name`. With `spiffe://…` and the like, they are
  /// addresses in the certificate.
  pub names: Vec<String>,
  /// Without it, anybody between the gateway and the server can pretend to be the server.
  pub verify: bool,
  /// Our own certificate and its key, for servers that ask who we are.
  pub client: Option<(PathBuf, PathBuf)>,
  pub min_version: TlsVersion,
  pub post_quantum: PostQuantum,
  /// What streams say they speak. Requests have their own words for it.
  pub alpn: Vec<String>,
  /// What a server wants to hear before TLS starts.
  pub start: Option<StartTls>,
  /// Accepts a server only if every signature behind its certificate is post-quantum.
  pub post_quantum_certificates: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Server {
  pub address: ServerName,
  /// 1 to 1000.
  pub weight: u32,
  /// Servers of group 0 work first, the others wait until they are needed.
  pub group: u32,
  /// Requests at the same time.
  pub connections: Option<usize>,
  pub state: ServerState,
}

/// How the config names a server.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ServerName {
  /// A name or an address, always with a port.
  Host(Authority),
  /// On this computer.
  Unix(UnixSocket),
}

impl ServerName {
  /// What the server is called in requests, if they don't name a host themselves.
  #[must_use]
  pub fn authority(&self) -> Authority {
    match self {
      Self::Host(host) => host.clone(),
      Self::Unix(_) => LOCALHOST.clone(),
    }
  }

  /// The same without the port.
  #[must_use]
  pub fn host(&self) -> &str {
    match self {
      Self::Host(host) => host.host(),
      Self::Unix(_) => LOCALHOST.host(),
    }
  }

  /// Where it is, unless it is a name that has to be looked up.
  #[must_use]
  pub fn place(&self) -> Option<Place> {
    match self {
      Self::Host(host) => host.as_str().parse().ok().map(Place::Ip),
      Self::Unix(socket) => Some(Place::Unix(*socket)),
    }
  }
}

static LOCALHOST: LazyLock<Authority> = LazyLock::new(|| Authority::from_static("localhost"));

impl fmt::Display for ServerName {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Host(host) => host.fmt(f),
      Self::Unix(socket) => socket.fmt(f),
    }
  }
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
  /// The same for a text that is made of what is known about the request or connection.
  HashText(Template),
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
  pub check: Check,
  pub interval: Duration,
  pub timeout: Duration,
  /// Good checks in a row before a server that was down is used again.
  pub rise: u32,
  /// Bad checks in a row before a server is down.
  pub fall: u32,
}

/// What a healthy server does.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Check {
  /// It accepts a connection.
  Connect,
  Http(HealthRequest),
  /// The health service of gRPC is happy with this service. Empty: with the server as a whole.
  Grpc(String),
  /// It answers `send` with something that has `expect` in it.
  Say {
    protocol: Protocol,
    send: Vec<u8>,
    expect: Vec<u8>,
  },
  /// It is a DNS server that knows this name.
  Dns {
    protocol: Protocol,
    name: String,
  },
  /// It is a broker that answers a device. A no to somebody without a password is an answer too.
  Mqtt,
  /// A program on this computer says so. It runs as `command <address> <port>`.
  Command(PathBuf),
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
  /// When every server had its try, the first ones get another one.
  pub again: bool,
  /// Before the second try. Each time after that it is twice as long, up to ten seconds.
  pub pause: Duration,
  /// Second tries for each 100 requests. 100 of them are always saved up at first.
  pub percent: u32,
  /// Answers that count as a failure of the server, for requests that may be repeated. With 504, a
  /// server that stays silent for too long is one too.
  pub statuses: Vec<StatusCode>,
}

/// The bounds for the requests at the same time that a server gets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Adaptive {
  pub min: usize,
  pub max: usize,
}

/// When a pool fails so much that asking it less helps it most.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Failing {
  /// From this part of failed requests on. An answer with status 500 or more is one.
  pub percent: u32,
  pub window: Duration,
  /// With fewer requests within that time, nobody can say.
  pub requests: u32,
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
  /// That serve connections. Without it, one for each processor.
  pub threads: Option<usize>,
  /// Client connections open at the same time. More of them wait.
  pub connections: usize,
  /// UDP sessions at the same time. Datagrams of more clients are dropped.
  pub udp_sessions: usize,
  /// For a client to send the head of a request.
  pub header_timeout: Duration,
  /// To connect to a backend, if its pool doesn't say something else.
  pub connect_timeout: Duration,
  /// Without any progress, in either direction.
  pub idle_timeout: Duration,
  /// Of a body that a rule wants to read. A longer one is refused.
  pub inspect_bytes: usize,
  /// For files of bodies that don't fit in memory. They have no name there.
  pub buffer_folder: PathBuf,
  /// For open requests to finish when the gateway stops.
  pub shutdown_timeout: Duration,
}

impl Config {
  /// The streams on an address.
  pub fn streams_at(
    &self,
    protocol: Protocol,
    address: SocketAddr,
  ) -> impl Iterator<Item = &Stream> {
    let streams = self.streams.iter();
    streams.filter(move |stream| {
      stream.enabled && stream.protocol == protocol && stream.listen.contains(&address)
    })
  }

  /// Which address of the config a client means. All addresses of a port share one socket if
  /// `0.0.0.0` is one of them, and then `local`, what the client sent to, tells them apart.
  #[must_use]
  pub fn nearest(&self, protocol: Protocol, open: SocketAddr, local: SocketAddr) -> SocketAddr {
    if !open.ip().is_unspecified() {
      return open;
    }
    let is_there = match protocol {
      Protocol::Tcp => self.listeners.iter().any(|one| one.address == local),
      Protocol::Udp => {
        let mut listeners = self.udp_listeners.iter();
        listeners.any(|one| one.address == local)
      }
    };
    if is_there { local } else { open }
  }

  /// For a gateway that is on its own.
  ///
  /// # Errors
  /// Says what is wrong, and where, in words for the person who wrote the file.
  pub fn parse(text: &str) -> Result<Self, ConfigError> {
    Self::parse_for(text, "")
  }

  /// `gateway` is the name of this gateway among those that work together.
  ///
  /// # Errors
  /// Says what is wrong, and where, in words for the person who wrote the file.
  pub fn parse_for(text: &str, gateway: &str) -> Result<Self, ConfigError> {
    let text = cluster::for_gateway(text, gateway)?;
    let file = toml::from_str(&text).map_err(|error| ConfigError(error.to_string()))?;
    check::check(file, gateway)
  }
}
