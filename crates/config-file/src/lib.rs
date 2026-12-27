//! The config file as it is written, before any check. `config` checks it and makes a `Config`.
//! Each option has its description here, which ends up in the reference: see [`schema()`].

pub mod access;
pub mod admin;
pub mod ai;
pub mod cluster;
pub mod dns;
pub mod filter;
pub mod forward;
pub mod mqtt;
pub mod rule;
mod schema;

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use schemars::JsonSchema;
use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::ai::{Ai, Mcp, Provider};
use crate::dns::{Dns, DnsZone, Site};
use crate::forward::ForwardProxy;
use crate::mqtt::Mqtt;
use crate::rule::{Cache, Counter, Limiter, Plugin, Policy, Rule, Split, Table};

pub use schema::schema;

/// Names of headers and values under which secrets usually travel.
pub const SECRETS: [&str; 23] = [
  "access_token",
  "api_key",
  "apikey",
  "authorization",
  "client_secret",
  "code",
  "cookie",
  "id_token",
  "key",
  // Leads to the call of somebody.
  "limentin-call",
  "passwd",
  "password",
  "proxy-authorization",
  "refresh_token",
  "secret",
  "session",
  "set-cookie",
  "sig",
  "signature",
  "token",
  "x-amz-security-token",
  "x-amz-signature",
  "x-api-key",
];

/// Everything that a config file can have in it.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct File {
  /// Sites and APIs: the addresses where clients come in with HTTP, and where each path goes.
  #[serde(default)]
  pub virtual_servers: Vec<VirtualServer>,
  /// TCP and UDP that isn't HTTP, such as a database, DNS or a game.
  #[serde(default)]
  pub streams: Vec<Stream>,
  /// The way out: programs and people inside reach the internet through these.
  #[serde(default)]
  pub forward_proxies: Vec<ForwardProxy>,
  /// Connected devices that speak MQTT, and their brokers.
  #[serde(default)]
  pub mqtt: Vec<Mqtt>,
  /// Answers questions of DNS.
  #[serde(default)]
  pub dns: Vec<Dns>,
  /// Zones of DNS that this gateway answers for.
  #[serde(default)]
  pub dns_zones: Vec<DnsZone>,
  /// The places where a service runs, for names in DNS that lead to one that works.
  #[serde(default)]
  pub sites: Vec<Site>,
  /// Who has AI models: your own servers, or a company.
  #[serde(default)]
  pub ai_providers: Vec<Provider>,
  /// Which AI models clients can ask for, who answers for them, and the budgets.
  #[serde(default)]
  pub ai: Vec<Ai>,
  /// Tools that AI models can call.
  #[serde(default)]
  pub mcp: Vec<Mcp>,
  /// The servers behind the gateway. Those of one pool stand in for each other.
  #[serde(default)]
  pub pools: Vec<Pool>,
  /// Options of addresses, such as TLS. An address without any needs no entry.
  #[serde(default)]
  pub listeners: Vec<Listener>,
  /// Certificates from files, or ones that the gateway gets by itself.
  #[serde(default)]
  pub certificates: Vec<Certificate>,
  /// Where the gateway gets certificates by itself.
  pub acme: Option<Acme>,
  /// Networks of proxies in front of the gateway. Only they are believed when they say who the
  /// client is.
  #[serde(default)]
  pub trusted_proxies: Vec<String>,
  /// A file with the secret that protects the cookies of the gateway. Several gateways need the
  /// same one.
  pub cookie_secret_file: Option<String>,
  /// Limits for the whole gateway.
  #[serde(default)]
  pub limits: Limits,
  /// Calls between browsers and media servers.
  #[serde(default)]
  pub webrtc: Vec<WebRtc>,
  /// Options of QUIC, which HTTP/3 runs on.
  #[serde(default)]
  pub quic: Quic,
  /// The config API, and who may use it.
  #[serde(default)]
  pub admin: admin::Admin,
  /// Other gateways that share the config and the work with this one.
  pub cluster: Option<cluster::Cluster>,
  /// Rules with a name, to use in several places.
  #[serde(default)]
  pub policies: Vec<Policy>,
  /// Tables that answer one text with another. Rules ask them with `table.<name>`.
  #[serde(default)]
  pub tables: Vec<Table>,
  /// Shares visitors out, such as for trying a new design. Rules ask with `split.<name>`.
  #[serde(default)]
  pub splits: Vec<Split>,
  /// Counts events, such as wrong passwords. Rules ask with `counter.<name>`.
  #[serde(default)]
  pub counters: Vec<Counter>,
  /// How much each client may ask for. The rule `limit` uses them.
  #[serde(default)]
  pub limiters: Vec<Limiter>,
  /// Code of your own, in a sandbox. The rule `plugin` runs it.
  #[serde(default)]
  pub plugins: Vec<Plugin>,
  /// Room for answers that are kept. The rule `cache` uses it.
  #[serde(default)]
  pub caches: Vec<Cache>,
  /// Whose tokens count. The rule `token` checks them.
  #[serde(default)]
  pub tokens: Vec<access::Tokens>,
  /// Identity providers where people sign in. The rule `sign_in` sends them there.
  #[serde(default)]
  pub sign_ins: Vec<access::SignIn>,
  /// Keys for programs. The rule `api_key` checks them.
  #[serde(default)]
  pub api_keys: Vec<access::ApiKeys>,
  /// Secrets that the gateway adds for a backend. The rule `credentials` names them.
  #[serde(default)]
  pub credentials: Vec<access::Credentials>,
  /// Looks for attacks in requests. The rule `filter` turns it on.
  #[serde(default)]
  pub filters: Vec<filter::Filter>,
  /// Keeps out programs that nobody invited. The rule `bots` turns it on.
  #[serde(default)]
  pub bots: Vec<filter::Bots>,
  /// Files with public keys. With them, every plugin needs a signature.
  #[serde(default)]
  pub plugin_signers: Vec<String>,
  /// Logs about requests, connections and calls.
  #[serde(default)]
  pub access_logs: Vec<AccessLog>,
  /// What the gateway says about its own work, and why requests failed. Without any, only the
  /// former goes to the error output.
  #[serde(default)]
  pub error_logs: Vec<ErrorLog>,
  /// Numbers for Prometheus.
  pub metrics: Option<Metrics>,
  /// Traces for OpenTelemetry.
  pub traces: Option<Traces>,
}

/// One log, with a line for each request. Its texts can have anything in them that rules know.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AccessLog {
  /// The file. Once it was moved away, the gateway begins a new one. With values in its name, such as
  /// `/var/log/limentin/${virtual_server}.log`, each request goes to the file that fits.
  pub file: Option<String>,
  /// Instead of a file: the address of a syslog server, or a socket such as `/dev/log`.
  pub syslog: Option<String>,
  /// The facility for syslog, such as `daemon` or `local7`.
  #[serde(default = "local0")]
  pub syslog_facility: String,
  /// The name of the program for syslog.
  #[serde(default = "own_name")]
  pub syslog_tag: String,
  /// The severity for syslog.
  #[serde(default = "info")]
  #[schemars(extend("enum" = ["debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"]))]
  pub syslog_severity: String,
  /// How a line looks, such as `${time.stamp} ${client} ${status}`.
  pub line: Option<String>,
  /// Instead of `line`: writes JSON, with a text for each field.
  pub fields: Option<BTreeMap<String, String>>,
  /// Only requests for which this condition holds.
  pub when: Option<String>,
  /// Only this share of the requests.
  #[serde(default = "all_percent")]
  pub percent: f64,
  /// Only these virtual servers, streams, forward proxies and the like. Without it, all.
  pub virtual_servers: Option<OneOrMany>,
  /// Names of headers, cookies and values whose content is never written.
  #[serde(default = "secrets")]
  pub mask: Vec<String>,
  /// One line for each visit instead of one for each request.
  pub sessions: Option<Sessions>,
  /// How it is written. With `async`, a thread of its own does it and no request waits. With `sync`,
  /// each request writes its lines by itself before it goes on, so none is lost, but a slow disk
  /// makes the gateway slow.
  #[serde(default = "in_a_thread")]
  #[schemars(extend("enum" = ["async", "sync"]))]
  pub write: String,
  /// Only with `async`: the most lines that may wait. When there are more, they are lost and counted.
  /// Without it, `10000`.
  pub queue: Option<u32>,
  /// Only with `async`: the longest that a line waits before it is written, in milliseconds. Without
  /// it, `200`, or `5000` with `gzip`.
  pub flush_ms: Option<u32>,
  /// Only for files with `async`: packs the lines while they are written, from `1` (fast) to `9`
  /// (small). `zcat` reads the file at any time.
  pub gzip: Option<u32>,
}

/// One log for errors and other messages.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ErrorLog {
  /// The file. Once it was moved away, the gateway begins a new one. Without a file and `syslog`, it
  /// is the error output.
  pub file: Option<String>,
  /// Instead of a file: the address of a syslog server, or a socket such as `/dev/log`.
  pub syslog: Option<String>,
  /// The facility for syslog, such as `daemon` or `local7`.
  #[serde(default = "local0")]
  pub syslog_facility: String,
  /// The name of the program for syslog.
  #[serde(default = "own_name")]
  pub syslog_tag: String,
  /// Only messages that matter at least this much. `error` has what failed, `warn` also what was
  /// refused by a limit or a rule, `notice` also what the gateway does, `info` also mistakes of
  /// clients, and `debug` a line for every request.
  #[serde(default = "notice")]
  #[schemars(extend("enum" = ["debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"]))]
  pub level: String,
  /// With `true`, each message is an object of JSON.
  #[serde(default)]
  pub json: bool,
  /// Only requests for these virtual servers, streams, forward proxies and the like. Without it, all
  /// of them, and what the gateway says about itself.
  pub virtual_servers: Option<OneOrMany>,
  /// Only requests for which this condition holds, such as `client in ['10.0.0.0/8']`. It doesn't
  /// count for what the gateway says about itself.
  pub when: Option<String>,
  /// How it is written. With `async`, a thread of its own does it and no request waits. With `sync`,
  /// each request writes its lines by itself before it goes on, so none is lost, but a slow disk
  /// makes the gateway slow.
  #[serde(default = "in_a_thread")]
  #[schemars(extend("enum" = ["async", "sync"]))]
  pub write: String,
  /// Only with `async`: the most lines that may wait. When there are more, they are lost and counted.
  /// Without it, `10000`.
  pub queue: Option<u32>,
  /// Only with `async`: the longest that a line waits before it is written, in milliseconds. Without
  /// it, `200`, or `5000` with `gzip`.
  pub flush_ms: Option<u32>,
  /// Only for files with `async`: packs the lines while they are written, from `1` (fast) to `9`
  /// (small). `zcat` reads the file at any time.
  pub gzip: Option<u32>,
}

/// What counts as one visit.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Sessions {
  /// What tells visitors apart, such as `${visitor}`.
  pub by: String,
  /// A visit is over when nothing came for so long.
  #[serde(default = "half_an_hour")]
  pub idle_seconds: u32,
  /// The most visits that are remembered at once.
  #[serde(default = "entries")]
  pub entries: u32,
}

/// Numbers for Prometheus.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
  /// The address where Prometheus reads `/metrics`.
  pub listen: String,
}

/// Traces for OpenTelemetry, over HTTP.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Traces {
  /// The pool with the collector.
  pub pool: String,
  /// The path that the collector listens on.
  #[serde(default = "traces_path")]
  pub path: String,
  /// The share of the requests that get a trace, unless the client brings its own.
  #[serde(default = "all_percent")]
  pub percent: f64,
  /// The name of the gateway in the traces.
  #[serde(default = "own_name")]
  pub service: String,
}

/// One site or API: where clients come in, and what happens to their requests.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VirtualServer {
  /// Its name, for logs, metrics and the API.
  pub name: String,
  /// Where it listens, such as `0.0.0.0:443`.
  pub listen: OneOrMany,
  /// With `false`, it takes no requests.
  #[serde(default = "yes")]
  pub enabled: bool,
  /// The names it answers for, such as `example.com` or `*.example.com`. Without any, it takes all
  /// names that nobody else has.
  #[serde(default)]
  pub hosts: Vec<String>,
  /// Addresses where it also takes the names that nobody has.
  #[serde(default)]
  pub default_on: OneOrMany,
  /// Where each path goes.
  pub routes: Vec<Route>,
  /// Names of `policies` whose rules come before its own.
  #[serde(default)]
  pub policies: Vec<String>,
  /// What happens to each request and each answer.
  #[serde(default)]
  pub rules: Vec<Rule>,
  /// Packs answers, so that they are shorter on the way. `{}` is enough.
  pub compression: Option<Compression>,
  /// The name of a cookie that tells visitors apart. Rules know them as `visitor`.
  pub visitor_cookie: Option<String>,
  /// The most requests at the same time. More get a 503.
  pub concurrent_requests: Option<u32>,
  /// The most new requests in a second. More get a 429.
  pub requests_per_second: Option<u32>,
  /// What clients get when no server is available.
  #[serde(default)]
  pub unavailable: Unavailable,
}

/// TCP or UDP that isn't HTTP.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Stream {
  /// Its name, for logs, metrics and the API.
  pub name: String,
  /// Where it listens, such as `0.0.0.0:5432`, or a range such as `0.0.0.0:6000-6099`.
  pub listen: OneOrMany,
  /// What it carries.
  #[serde(default = "tcp")]
  #[schemars(extend("enum" = ["tcp", "udp"]))]
  pub protocol: String,
  /// With `false`, it takes no connections.
  #[serde(default = "yes")]
  pub enabled: bool,
  /// Only for clients that ask for one of these names in their TLS handshake.
  #[serde(default)]
  pub hosts: Vec<String>,
  /// With `true`, nobody opens the TLS of the client on the way.
  #[serde(default)]
  pub pass_tls: bool,
  /// How clients ask for TLS, when they don't begin with it.
  #[schemars(extend("enum" = ["postgres"]))]
  pub start_tls: Option<String>,
  /// The protocols that it offers in the TLS handshake.
  #[serde(default)]
  pub alpn: Vec<String>,
  /// Where connections go when no rule says otherwise.
  pub pool: Option<String>,
  /// Names of `policies` whose rules come before its own.
  #[serde(default)]
  pub policies: Vec<String>,
  /// What happens to each new connection.
  #[serde(default)]
  pub rules: Vec<Rule>,
  /// With a range of ports: servers get each connection on the port that the client chose.
  #[serde(default)]
  pub keep_port: bool,
  /// How long nothing may move before the gateway ends it.
  pub idle_seconds: Option<u32>,
  /// The most connections or sessions at the same time.
  pub connections: Option<u32>,
  /// The most new connections in a second.
  pub connections_per_second: Option<u32>,
  /// For UDP: how many datagrams answer one question. 1 for DNS.
  pub answers: Option<u32>,
  /// For UDP with `answers`: how long a server may take before the next one is asked.
  pub answer_timeout_ms: Option<u32>,
}

/// What clients get when no server is available.
#[derive(Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Unavailable {
  /// The status.
  pub status: u16,
  /// The text.
  pub text: String,
}

impl Default for Unavailable {
  fn default() -> Self {
    Self {
      status: 503,
      text: "no server is available".to_owned(),
    }
  }
}

/// Options of one address.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Listener {
  /// The address, written as in `listen`.
  pub address: String,
  /// Whether the options are for TCP, which includes HTTP/3, or for a UDP stream.
  #[serde(default = "tcp")]
  #[schemars(extend("enum" = ["tcp", "udp"]))]
  pub protocol: String,
  /// Only the traffic of this network interface, such as `eth0`. Linux only.
  pub interface: Option<String>,
  /// Connections begin with a PROXY protocol header, which says who the client is. Only
  /// `trusted_proxies` can send one.
  #[serde(default)]
  pub proxy_protocol: bool,
  /// How many connections may wait to be accepted.
  pub backlog: Option<u32>,
  /// Whether the system checks if silent clients are still there.
  pub keepalive: Option<bool>,
  /// What the system keeps of what clients send, in bytes.
  pub receive_buffer: Option<u32>,
  /// What the system keeps of what clients get, in bytes.
  pub send_buffer: Option<u32>,
  /// HTTP/2. It is on with TLS, and off without.
  pub http2: Option<bool>,
  /// HTTP/3. It is on with TLS when it can work. With `true`, it is an error when it can't.
  pub http3: Option<bool>,
  /// The UDP port that clients are told, when something in between changes it.
  pub http3_port: Option<u16>,
  /// TLS, with its certificates.
  pub tls: Option<Tls>,
}

/// Options of QUIC, which HTTP/3 runs on.
#[derive(Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Quic {
  /// When new clients have to show that their address is their own, which costs one round trip.
  #[schemars(extend("enum" = ["under-load", "always"]))]
  pub address_check: String,
  /// The most connections of one address, or of one `/64` with IPv6, before that address has to
  /// show that it is real.
  pub connections_per_client: u32,
  /// The number of this gateway in hexadecimal, for a load balancer for UDP in front of several
  /// gateways.
  pub server_id: Option<String>,
  /// The key that hides `server_id`, 32 hexadecimal digits. All gateways have the same.
  pub server_id_key: Option<String>,
  /// Which of up to seven keys this is, while keys are replaced.
  pub server_id_rotation: u8,
  /// A folder that gets one file for each connection, in the format qlog.
  pub debug_folder: Option<String>,
}

impl Default for Quic {
  fn default() -> Self {
    Self {
      address_check: "under-load".to_owned(),
      connections_per_client: 256,
      server_id: None,
      server_id_key: None,
      server_id_rotation: 0,
      debug_folder: None,
    }
  }
}

/// One certificate. It comes from two files, or with `hosts` from an authority.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
  /// Its name, for `tls`.
  pub name: String,
  /// The file with the certificate and those between it and its authority, in PEM.
  pub certificate: Option<String>,
  /// The file with the private key, in PEM.
  pub key: Option<String>,
  /// A file with proof that it isn't revoked, in DER.
  pub ocsp: Option<String>,
  /// Instead of files: the names it is for. The gateway gets it with `acme` and renews it.
  #[serde(default)]
  pub hosts: Vec<String>,
  /// The names of clients who get it, whatever it says itself. `*` is everybody.
  #[serde(default)]
  pub serve: Vec<String>,
}

/// Where the gateway gets certificates by itself.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Acme {
  /// The folder where it keeps the certificates and its account.
  pub folder: String,
  /// You agree with the terms of the authority.
  pub terms_agreed: bool,
  /// Where the authority can write to, such as `mailto:admin@example.com`.
  pub contact: Option<String>,
  /// The address of the authority.
  #[serde(default = "lets_encrypt")]
  pub directory: String,
  /// A file with the authorities to trust when talking to it, for tests.
  pub authorities: Option<String>,
  /// A program that changes DNS, for names with a star. It runs as `<command> add|remove <name>
  /// <value>`.
  pub dns_command: Option<String>,
  /// How long to wait after such a change.
  #[serde(default = "thirty")]
  pub dns_seconds: u32,
}

/// TLS with clients.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Tls {
  /// Names of `certificates`. The name that a client asks for chooses one, and otherwise it is the
  /// first.
  pub certificates: Vec<String>,
  /// The oldest version that a client may use.
  #[serde(default = "oldest_tls")]
  #[schemars(extend("enum" = ["1.2", "1.3"]))]
  pub min_version: String,
  /// Asks clients for a certificate.
  pub client_certificates: Option<ClientCertificates>,
  /// Keys that a quantum computer can't find out. `required` refuses clients that can't, and needs
  /// `min_version` 1.3.
  #[serde(default = "preferred")]
  #[schemars(extend("enum" = ["preferred", "required", "off"]))]
  pub post_quantum: String,
  /// Clients that come back send their first GET at once. Somebody who recorded it could send it
  /// again, so it only suits what changes nothing.
  #[serde(default)]
  pub early_data: bool,
}

/// What clients have to show.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientCertificates {
  /// The file with the authorities that sign them, in PEM.
  pub authorities: String,
  /// With `false`, clients without one get in too.
  #[serde(default = "yes")]
  pub required: bool,
  /// With `false`, any certificate gets in, and only rules can tell.
  #[serde(default = "yes")]
  pub verify: bool,
  /// A file with the certificates that don't count any more, in PEM or DER.
  pub revoked: Option<String>,
  /// Only certificates that a quantum computer can't fake.
  #[serde(default)]
  pub post_quantum_certificates: bool,
}

/// Where a path goes. An exact path counts first, then the regular expressions in their order, and
/// then the longest path.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Route {
  /// The path and everything below it. `/blog*` is everything that begins like this.
  pub path: Option<String>,
  /// Only this path, and nothing below it.
  #[serde(default)]
  pub exact: bool,
  /// Instead of `path`: a regular expression for the path.
  pub matches: Option<String>,
  /// With `matches`: another expression that takes something out again.
  pub except: Option<String>,
  /// No regular expression is tried when this is the longest path that fits.
  #[serde(default)]
  pub before_matches: bool,
  /// Only rules and other routes lead here. Clients get a 404.
  #[serde(default)]
  pub internal: bool,
  /// A name that the rule `go_to` can use.
  pub name: Option<String>,
  /// The servers that answer.
  pub pool: Option<String>,
  /// Answers with files of a folder. What isn't there goes on to `pool`, if there is one.
  pub files: Option<TextOr<FilesTable>>,
  /// Names of `policies` whose rules come before its own.
  #[serde(default)]
  pub policies: Vec<String>,
  /// What happens to requests of this route, after the rules of the virtual server.
  #[serde(default)]
  pub rules: Vec<Rule>,
  /// Takes `path` away before the request goes on.
  #[serde(default)]
  pub strip_prefix: bool,
  /// How long nothing may move on it, such as in a chat. Without it, it is the one of `limits`.
  pub idle_seconds: Option<u32>,
  /// The longest body of a request. Without it, it is the one of `limits`.
  pub max_request_bytes: Option<u64>,
  /// With `false`, its answers aren't packed.
  #[serde(default = "yes")]
  pub compression: bool,
  /// Takes in whole bodies before they go on.
  #[serde(default)]
  pub buffer: Buffering,
  /// Lets sessions of WebTransport through.
  #[serde(default)]
  pub webtransport: WebTransport,
  /// The name of a `webrtc`. What the servers answer here announces calls.
  pub webrtc: Option<String>,
  /// The name of an `mqtt`, for devices that come over a WebSocket.
  pub mqtt: Option<String>,
  /// The name of an `ai`, which answers.
  pub ai: Option<String>,
  /// The name of an `mcp`, which answers.
  pub mcp: Option<String>,
  /// The name of a `dns`, which answers questions over HTTPS.
  pub dns: Option<String>,
  /// Answers with the config API. The rules have to find out who asks.
  #[serde(default)]
  pub admin: bool,
}

/// Files of a folder.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FilesTable {
  /// The folder.
  pub folder: String,
  /// The file for the address of a folder.
  #[serde(default = "index")]
  pub index: OneOrMany,
  /// Also tries the name with these endings, such as `.html`.
  #[serde(default)]
  pub endings: Vec<String>,
  /// A file of the folder for everything that isn't there, such as `/index.html`.
  pub fallback: Option<String>,
  /// The path to go on with when nothing is there, such as `/index.php${with_query}`. It can lead
  /// to another route.
  pub otherwise: Option<String>,
  /// Sends `app.js.br` or `app.js.gz` instead of `app.js` to clients that can read it. `br`, `zstd`
  /// and `gzip`.
  #[serde(default)]
  pub packed: Vec<String>,
  /// Shows what is in a folder without an index.
  #[serde(default)]
  pub listing: bool,
  /// Also sends files that begin with a dot, and scripts.
  #[serde(default)]
  pub hidden: bool,
  /// The charset of texts.
  #[serde(default = "utf_8")]
  pub charset: String,
  /// More types, by the ending of the name.
  #[serde(default)]
  pub types: BTreeMap<String, String>,
}

impl FilesTable {
  pub fn of(folder: String) -> Self {
    Self {
      folder,
      index: index(),
      endings: Vec::new(),
      fallback: None,
      otherwise: None,
      packed: Vec::new(),
      listing: false,
      hidden: false,
      charset: utf_8(),
      types: BTreeMap::new(),
    }
  }
}

fn index() -> OneOrMany {
  OneOrMany(vec!["index.html".to_owned()])
}

fn utf_8() -> String {
  "utf-8".to_owned()
}

/// Calls between browsers and media servers.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebRtc {
  /// Its name, for routes.
  pub name: String,
  /// The UDP address where media comes in.
  pub listen: String,
  /// Where clients find that address, when it is another one.
  pub public: Option<OneOrMany>,
  /// The most calls at the same time.
  #[serde(default = "calls")]
  pub calls: u32,
  /// The most calls from one address, or from one `/64` with IPv6.
  #[serde(default = "calls_per_client")]
  pub calls_per_client: u32,
  /// The most addresses that a client may use for one call.
  #[serde(default = "paths_per_call")]
  pub paths_per_call: u32,
  /// A call is over when nothing came from its client for so long.
  #[serde(default = "a_minute")]
  pub silence_seconds: u32,
  /// For networks without UDP: carries the packets over TLS.
  pub relay: Option<Relay>,
}

/// Carries the packets of calls over TLS, as a TURN server.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Relay {
  /// The address, which can be the one of a virtual server with TLS.
  pub listen: OneOrMany,
  /// What clients are told, such as `turns:calls.example.com:443?transport=tcp`.
  pub urls: OneOrMany,
  /// A file with the secret for the passwords. Without it, the gateway makes one.
  pub secret_file: Option<String>,
  /// How long a password counts.
  #[serde(default = "a_day")]
  pub lifetime_seconds: u32,
}

fn calls() -> u32 {
  10_000
}

fn calls_per_client() -> u32 {
  100
}

fn paths_per_call() -> u32 {
  8
}

fn a_minute() -> u32 {
  60
}

fn a_day() -> u32 {
  24 * 60 * 60
}

/// `true`, `false` or a table with limits.
#[derive(Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum WebTransport {
  Switch(bool),
  Limits(SessionLimits),
}

impl Default for WebTransport {
  fn default() -> Self {
    Self::Switch(false)
  }
}

/// The limits of one session of WebTransport.
#[derive(Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SessionLimits {
  /// The most open streams.
  pub streams: u32,
  /// The most datagrams in a second. More are dropped.
  pub datagrams_per_second: Option<u32>,
  /// The session is over when nothing moved for so long.
  pub idle_seconds: u32,
  /// The longest a session can last.
  pub lifetime_seconds: Option<u32>,
}

impl Default for SessionLimits {
  fn default() -> Self {
    Self {
      streams: 100,
      datagrams_per_second: None,
      idle_seconds: 600,
      lifetime_seconds: None,
    }
  }
}

/// How much of a body the gateway takes in before it goes on.
#[derive(Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Buffering {
  /// Takes in a request up to this length before a server gets it.
  pub request_bytes: u32,
  /// Takes an answer from the server as fast as it can, up to this length, for slow clients.
  pub answer_bytes: u32,
  /// What is longer goes to a file, up to this length.
  pub answer_disk_bytes: u64,
}

/// Packs answers, so that they are shorter on the way.
#[derive(Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Compression {
  /// What the gateway offers, the best first.
  pub codings: Vec<String>,
  /// How hard it tries, for each coding.
  pub levels: CompressionLevels,
  /// Shorter answers go as they are.
  pub min_bytes: u64,
  /// The content types that are worth it.
  pub types: Vec<String>,
  /// Also packs answers over TLS that depend on who asks. An attacker who can put text of their own
  /// into such a page could guess secrets in it.
  pub private: bool,
  /// Unpacks answers for clients that can't.
  pub unpack: bool,
}

impl Default for Compression {
  fn default() -> Self {
    let all = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
    Self {
      codings: all(&["zstd", "br", "gzip"]),
      levels: CompressionLevels::default(),
      min_bytes: 1024,
      types: all(&[
        "application/javascript",
        "application/json",
        "application/manifest+json",
        "application/wasm",
        "application/xml",
        "image/svg+xml",
        "text/css",
        "text/html",
        "text/javascript",
        "text/plain",
        "text/xml",
      ]),
      private: false,
      unpack: false,
    }
  }
}

/// Higher levels make answers shorter and take more computing time. The hardest ones are for files that
/// are packed in advance: with them, clients wait longer than a shorter answer saves.
#[derive(Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CompressionLevels {
  /// From 1 to 19.
  pub zstd: u8,
  /// For Brotli, from 0 to 11.
  pub br: u8,
  /// From 1 to 9.
  pub gzip: u8,
}

impl Default for CompressionLevels {
  fn default() -> Self {
    Self {
      zstd: 3,
      br: 5,
      gzip: 5,
    }
  }
}

/// Servers that stand in for each other.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Pool {
  /// Its name, for routes and rules.
  pub name: String,
  /// The servers. An address is enough: `10.0.0.1:80`, `app.internal:80` or `unix:/run/app.sock`.
  pub servers: Vec<TextOr<Server>>,
  /// Who gets the next request.
  #[serde(default = "round_robin")]
  #[schemars(extend("enum" = ["round-robin", "least-connections", "least-time", "random", "hash"]))]
  pub balance: String,
  /// With `balance = "hash"`: what leads to a server. `client`, `path`, `header:<name>`,
  /// `cookie:<name>`, or a text with values such as `${host}${path}`.
  pub hash: Option<String>,
  /// Keeps each client on its server.
  pub sticky: Option<Sticky>,
  /// Asks the servers again and again whether they work.
  pub health: Option<Health>,
  /// Learns from real requests which servers don't work.
  #[serde(default)]
  pub passive: Passive,
  /// Asks another server when one fails. A request that may have had an effect is never repeated.
  #[serde(default)]
  pub retry: Retry,
  /// Lets requests wait while every server is at its limit.
  pub queue: Option<Queue>,
  /// Finds out by itself how many requests at once the servers answer quickly.
  pub adaptive: Option<Adaptive>,
  /// Refuses most requests at once while most answers are errors.
  pub failing: Option<Failing>,
  /// How long it takes until a server that came back gets its full share.
  #[serde(default)]
  pub slow_start_seconds: u32,
  /// Servers of the next group help when fewer than so many work.
  #[serde(default = "one")]
  pub min_available: u32,
  /// Tells servers who the client is, with a header in front of each connection.
  #[schemars(extend("enum" = ["v1", "v2"]))]
  pub send_proxy_protocol: Option<String>,
  /// Talks HTTP/2 to the servers. It is on with `tls`, and gRPC needs it.
  pub http2: Option<bool>,
  /// Talks HTTP/3 to the servers while UDP gets through. `"only"` never goes back to TCP.
  #[serde(default)]
  pub http3: PoolHttp3,
  /// Talks TLS to the servers. `{}` is enough.
  pub tls: Option<PoolTls>,
  /// How often the names of servers are looked up again.
  #[serde(default = "ten")]
  pub resolve_seconds: u32,
  /// How long connecting to a server may take. Without it, it is the one of `limits`.
  pub connect_timeout_seconds: Option<u32>,
  /// Connections to the servers that stay open for the next requests.
  pub keep: Option<Keep>,
  /// The addresses of this computer that servers see, or `client` for the one of the client.
  pub source: Option<OneOrMany>,
  /// A program on each server that says how much work it can take.
  pub agent: Option<Agent>,
  /// A program that chooses the server, with the Endpoint Picker Protocol of Kubernetes.
  pub picker: Option<ai::Picker>,
  /// The servers run scripts and speak FastCGI, such as the one of PHP.
  pub fastcgi: Option<FastCgi>,
}

/// Connections of HTTP/1 that nobody uses at the moment. HTTP/2 and HTTP/3 need only a few, which
/// stay open.
#[derive(Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Keep {
  /// The most of them to each server, for each thread of the gateway. With 0, each request gets a
  /// new connection.
  pub connections: u32,
  /// How long they stay open. It has to be shorter than the time after which the servers close them.
  pub idle_seconds: u32,
}

impl Default for Keep {
  fn default() -> Self {
    Self {
      connections: 256,
      idle_seconds: 30,
    }
  }
}

/// Servers that run scripts.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FastCgi {
  /// Where the server finds the scripts.
  pub folder: String,
  /// Tells the server where links in `folder` lead.
  #[serde(default)]
  pub follow_links: bool,
  /// This script for every request.
  pub script: Option<String>,
  /// The script for the address of a folder.
  #[serde(default = "index_php")]
  pub index: String,
  /// How the names of scripts end.
  #[serde(default = "php")]
  pub ending: String,
  /// Also sends paths that don't lead to a script, such as `/about` or `/photo.jpg/a.php`. Without
  /// it, they get status 404, because PHP may run `photo.jpg` for the second one, which somebody
  /// may have uploaded.
  #[serde(default)]
  pub any_path: bool,
  /// More values for the script. An empty text takes one away.
  #[serde(default)]
  pub params: BTreeMap<String, String>,
  /// How many connections to each server stay open.
  #[serde(default)]
  pub keep: u32,
  /// The longest body of a request that doesn't say its length.
  #[serde(default = "a_megabyte")]
  pub unknown_length_bytes: u32,
}

fn index_php() -> String {
  "index.php".to_owned()
}

fn php() -> String {
  ".php".to_owned()
}

fn a_megabyte() -> u32 {
  1024 * 1024
}

/// `true`, `false` or `"only"`.
#[derive(Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum PoolHttp3 {
  Switch(bool),
  Word(String),
}

impl Default for PoolHttp3 {
  fn default() -> Self {
    Self::Switch(false)
  }
}

/// A program on each server that says `50%`, `drain` or `down`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Agent {
  /// Its port.
  pub port: u16,
  /// How often it is asked.
  #[serde(default = "five")]
  pub interval_seconds: u32,
}

/// One server of a pool.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Server {
  /// Its address: `10.0.0.1:80`, `app.internal:80` or `unix:/run/app.sock`.
  pub address: String,
  /// How much it gets compared with the others.
  #[serde(default = "one")]
  pub weight: u32,
  /// Servers with a higher number only help when those with a lower one are too few.
  #[serde(default)]
  pub group: u32,
  /// The most requests at the same time.
  pub connections: Option<u32>,
  /// With `drain`, only clients that belong to it still come. With `offline`, nobody does.
  #[serde(default = "enabled")]
  #[schemars(extend("enum" = ["enabled", "drain", "offline"]))]
  pub state: String,
}

/// TLS with servers.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PoolTls {
  /// The name that the certificate of the server has to have. Without it, it is the one in
  /// `address`.
  pub name: Option<String>,
  /// Instead of `name`: one of these is enough.
  #[serde(default)]
  pub names: Vec<String>,
  /// The file with the authorities that sign the certificates, in PEM. Without it, those of the
  /// system count.
  pub authorities: Option<String>,
  /// With `false`, any certificate will do. Somebody in between could then read everything.
  #[serde(default = "yes")]
  pub verify: bool,
  /// The file with a certificate that the gateway shows to servers, in PEM.
  pub certificate: Option<String>,
  /// The file with its private key, in PEM.
  pub key: Option<String>,
  /// The oldest version that a server may use.
  #[serde(default = "oldest_tls")]
  #[schemars(extend("enum" = ["1.2", "1.3"]))]
  pub min_version: String,
  /// Keys that a quantum computer can't find out. `required` refuses servers that can't.
  #[serde(default = "preferred")]
  #[schemars(extend("enum" = ["preferred", "required", "off"]))]
  pub post_quantum: String,
  /// Only certificates that a quantum computer can't fake.
  #[serde(default)]
  pub post_quantum_certificates: bool,
  /// The protocols to offer in the handshake, for a pool of streams.
  #[serde(default)]
  pub alpn: Vec<String>,
  /// How servers want to be asked for TLS, when they don't begin with it.
  #[schemars(extend("enum" = ["postgres"]))]
  pub start_tls: Option<String>,
}

/// Keeps each client on its server.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Sticky {
  /// What tells clients apart: `own-cookie`, `client`, `path`, `header:<name>` or `cookie:<name>`.
  pub by: String,
  /// The name of the cookie of the gateway, with `own-cookie`.
  pub cookie: Option<String>,
  /// How long it lasts after the last request.
  pub seconds: Option<u32>,
  /// The most clients that are remembered.
  #[serde(default = "entries")]
  pub entries: u32,
  /// Answers with an error instead of another server when that server is gone.
  #[serde(default)]
  pub refuse_when_down: bool,
}

/// Asks servers again and again whether they work. Without any of the questions, it only connects.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Health {
  /// Asks for this path over HTTP. With `fastcgi`, it is the `ping.path` of PHP.
  pub path: Option<String>,
  /// Asks the health service of gRPC about this service.
  pub grpc: Option<String>,
  /// The host to ask for.
  pub host: Option<String>,
  /// The statuses that are good, such as `200-299,401`.
  pub statuses: Option<String>,
  /// What to use for `send`, `expect` and `dns`.
  #[schemars(extend("enum" = ["tcp", "udp"]))]
  pub protocol: Option<String>,
  /// Sends this text, or bytes as in `hex:0a0b`.
  pub send: Option<String>,
  /// The answer has to have this in it.
  pub expect: Option<String>,
  /// Asks a DNS server for this name.
  pub dns: Option<String>,
  /// Says hello to a broker as a device would.
  #[serde(default)]
  pub mqtt: bool,
  /// Runs this program with the address and the port. The server works when it ends with 0.
  pub command: Option<String>,
  /// How often.
  #[serde(default = "five")]
  pub interval_seconds: u32,
  /// How long an answer may take.
  #[serde(default = "two")]
  pub timeout_seconds: u32,
  /// How many good answers bring a server back.
  #[serde(default = "two")]
  pub rise: u32,
  /// How many bad answers take a server out.
  #[serde(default = "three")]
  pub fall: u32,
}

/// Learns from real requests which servers don't work.
#[derive(Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Passive {
  /// After so many failures in a row, a server gets a break.
  pub failures: u32,
  /// How long that break is.
  pub pause_seconds: u32,
}

impl Default for Passive {
  fn default() -> Self {
    Self {
      failures: 3,
      pause_seconds: 10,
    }
  }
}

/// Asks another server when one fails.
#[derive(Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Retry {
  /// The most servers for one request, with the first.
  pub attempts: u32,
  /// No new try begins after this time.
  pub within_seconds: u32,
  /// The most tries compared with the requests, so that a broken pool isn't asked twice as much.
  pub percent: u32,
  /// Answers with these statuses count as a failure too, such as 503.
  pub statuses: Vec<u16>,
  /// Asks the same server again when there is no other one.
  pub again: bool,
  /// Waits so long before each other try.
  pub pause_ms: u32,
}

impl Default for Retry {
  fn default() -> Self {
    Self {
      attempts: 2,
      within_seconds: 5,
      percent: 20,
      statuses: Vec::new(),
      again: false,
      pause_ms: 0,
    }
  }
}

/// The limit of requests at once that the gateway finds out by itself.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Adaptive {
  /// Never less than this.
  #[serde(default = "one")]
  pub min: u32,
  /// Never more than this.
  #[serde(default = "thousand")]
  pub max: u32,
}

/// When a pool counts as broken.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Failing {
  /// The share of errors from which on requests are refused.
  pub percent: u32,
  /// The time that is looked at.
  #[serde(default = "ten")]
  pub seconds: u32,
  /// The least requests in that time.
  #[serde(default = "twenty")]
  pub requests: u32,
}

/// Where requests wait while every server is at its limit.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Queue {
  /// The most that wait.
  pub length: u32,
  /// The longest that one waits.
  pub timeout_seconds: u32,
}

/// Limits for the whole gateway.
#[derive(Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
  /// How many threads work on connections. Without it, one for each processor.
  pub threads: Option<u32>,
  /// The most open connections of clients on each address.
  pub connections: u32,
  /// The most sessions of UDP streams, all together.
  pub udp_sessions: u32,
  /// How long a client may take for the header of a request.
  pub header_timeout_seconds: u32,
  /// How long connecting to a server may take.
  pub connect_timeout_seconds: u32,
  /// How long nothing may move on a connection.
  pub idle_timeout_seconds: u32,
  /// How long open requests may go on when the gateway stops.
  pub shutdown_timeout_seconds: u32,
  /// The longest body of a request. 0 is no limit.
  pub max_request_bytes: u64,
  /// How much of a body rules can see. A longer one is refused when a rule needs it.
  pub inspect_bytes: u32,
  /// The folder for answers that wait on disk. Without it, the one of the system for such files.
  #[schemars(extend("default" = null))]
  pub buffer_folder: String,
}

impl Default for Limits {
  fn default() -> Self {
    Self {
      threads: None,
      connections: 10_000,
      udp_sessions: 10_000,
      header_timeout_seconds: 30,
      connect_timeout_seconds: 5,
      idle_timeout_seconds: 60,
      shutdown_timeout_seconds: 30,
      max_request_bytes: 0,
      inspect_bytes: 65_536,
      buffer_folder: std::env::temp_dir().to_string_lossy().into_owned(),
    }
  }
}

fn yes() -> bool {
  true
}
fn one() -> u32 {
  1
}
fn two() -> u32 {
  2
}
fn three() -> u32 {
  3
}
fn five() -> u32 {
  5
}
fn ten() -> u32 {
  10
}
fn twenty() -> u32 {
  20
}
fn thousand() -> u32 {
  1000
}
fn all_percent() -> f64 {
  100.0
}
fn half_an_hour() -> u32 {
  1800
}
fn traces_path() -> String {
  "/v1/traces".to_owned()
}
fn own_name() -> String {
  "limentin".to_owned()
}
fn in_a_thread() -> String {
  "async".to_owned()
}
fn local0() -> String {
  "local0".to_owned()
}
fn info() -> String {
  "info".to_owned()
}
fn notice() -> String {
  "notice".to_owned()
}
fn secrets() -> Vec<String> {
  SECRETS.map(str::to_owned).into()
}
fn thirty() -> u32 {
  30
}
fn lets_encrypt() -> String {
  "https://acme-v02.api.letsencrypt.org/directory".to_owned()
}
fn preferred() -> String {
  "preferred".to_owned()
}
fn oldest_tls() -> String {
  "1.2".to_owned()
}
fn entries() -> u32 {
  100_000
}
fn round_robin() -> String {
  "round-robin".to_owned()
}
fn enabled() -> String {
  "enabled".to_owned()
}
fn tcp() -> String {
  "tcp".to_owned()
}

/// `"a"` or `["a", "b"]`.
#[derive(Default)]
pub struct OneOrMany(pub Vec<String>);

impl<'de> Deserialize<'de> for OneOrMany {
  fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct Either;
    impl<'de> Visitor<'de> for Either {
      type Value = OneOrMany;
      fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a text or a list of texts")
      }
      fn visit_str<E>(self, text: &str) -> Result<OneOrMany, E> {
        Ok(OneOrMany(vec![text.to_owned()]))
      }
      fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<OneOrMany, A::Error> {
        let mut all = Vec::new();
        while let Some(item) = items.next_element()? {
          all.push(item);
        }
        Ok(OneOrMany(all))
      }
    }
    deserializer.deserialize_any(Either)
  }
}

/// A text as the short form of a table.
pub enum TextOr<T> {
  Text(String),
  Table(T),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for TextOr<T> {
  fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct Either<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Either<T> {
      type Value = TextOr<T>;
      fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a text or a table")
      }
      fn visit_str<E>(self, text: &str) -> Result<TextOr<T>, E> {
        Ok(TextOr::Text(text.to_owned()))
      }
      fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<TextOr<T>, A::Error> {
        T::deserialize(MapAccessDeserializer::new(map)).map(TextOr::Table)
      }
    }
    deserializer.deserialize_any(Either(PhantomData))
  }
}
