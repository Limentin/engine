//! The config file as it is written, before any check. `config` checks it and makes a `Config`.

pub mod access;
pub mod admin;
pub mod ai;
pub mod cluster;
pub mod dns;
pub mod filter;
pub mod forward;
pub mod mqtt;
pub mod rule;

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::ai::{Ai, Mcp, Provider};
use crate::dns::{Dns, DnsZone, Site};
use crate::forward::ForwardProxy;
use crate::mqtt::Mqtt;
use crate::rule::{Cache, Counter, Limiter, Plugin, Policy, Rule, Split, Table};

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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
  #[serde(default)]
  pub virtual_servers: Vec<VirtualServer>,
  #[serde(default)]
  pub streams: Vec<Stream>,
  #[serde(default)]
  pub forward_proxies: Vec<ForwardProxy>,
  #[serde(default)]
  pub mqtt: Vec<Mqtt>,
  #[serde(default)]
  pub dns: Vec<Dns>,
  #[serde(default)]
  pub dns_zones: Vec<DnsZone>,
  #[serde(default)]
  pub sites: Vec<Site>,
  #[serde(default)]
  pub ai_providers: Vec<Provider>,
  #[serde(default)]
  pub ai: Vec<Ai>,
  #[serde(default)]
  pub mcp: Vec<Mcp>,
  #[serde(default)]
  pub pools: Vec<Pool>,
  #[serde(default)]
  pub listeners: Vec<Listener>,
  #[serde(default)]
  pub certificates: Vec<Certificate>,
  pub acme: Option<Acme>,
  #[serde(default)]
  pub trusted_proxies: Vec<String>,
  pub cookie_secret_file: Option<String>,
  #[serde(default)]
  pub limits: Limits,
  #[serde(default)]
  pub webrtc: Vec<WebRtc>,
  #[serde(default)]
  pub quic: Quic,
  #[serde(default)]
  pub admin: admin::Admin,
  pub cluster: Option<cluster::Cluster>,
  #[serde(default)]
  pub policies: Vec<Policy>,
  #[serde(default)]
  pub tables: Vec<Table>,
  #[serde(default)]
  pub splits: Vec<Split>,
  #[serde(default)]
  pub counters: Vec<Counter>,
  #[serde(default)]
  pub limiters: Vec<Limiter>,
  #[serde(default)]
  pub plugins: Vec<Plugin>,
  #[serde(default)]
  pub caches: Vec<Cache>,
  #[serde(default)]
  pub tokens: Vec<access::Tokens>,
  #[serde(default)]
  pub sign_ins: Vec<access::SignIn>,
  #[serde(default)]
  pub api_keys: Vec<access::ApiKeys>,
  #[serde(default)]
  pub credentials: Vec<access::Credentials>,
  #[serde(default)]
  pub filters: Vec<filter::Filter>,
  #[serde(default)]
  pub bots: Vec<filter::Bots>,
  /// Public keys. With them, every plugin needs a signature.
  #[serde(default)]
  pub plugin_signers: Vec<String>,
  #[serde(default)]
  pub access_logs: Vec<AccessLog>,
  pub metrics: Option<Metrics>,
  pub traces: Option<Traces>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessLog {
  pub file: Option<String>,
  pub syslog: Option<String>,
  pub line: Option<String>,
  pub fields: Option<BTreeMap<String, String>>,
  pub when: Option<String>,
  #[serde(default = "all_percent")]
  pub percent: f64,
  pub virtual_servers: Option<OneOrMany>,
  #[serde(default = "secrets")]
  pub mask: Vec<String>,
  pub sessions: Option<Sessions>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sessions {
  pub by: String,
  #[serde(default = "half_an_hour")]
  pub idle_seconds: u32,
  #[serde(default = "entries")]
  pub entries: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
  pub listen: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Traces {
  pub pool: String,
  #[serde(default = "traces_path")]
  pub path: String,
  #[serde(default = "all_percent")]
  pub percent: f64,
  #[serde(default = "own_name")]
  pub service: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtualServer {
  pub name: String,
  pub listen: OneOrMany,
  #[serde(default = "yes")]
  pub enabled: bool,
  #[serde(default)]
  pub hosts: Vec<String>,
  #[serde(default)]
  pub default_on: OneOrMany,
  pub routes: Vec<Route>,
  #[serde(default)]
  pub policies: Vec<String>,
  #[serde(default)]
  pub rules: Vec<Rule>,
  pub compression: Option<Compression>,
  pub visitor_cookie: Option<String>,
  pub concurrent_requests: Option<u32>,
  pub requests_per_second: Option<u32>,
  #[serde(default)]
  pub unavailable: Unavailable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stream {
  pub name: String,
  pub listen: OneOrMany,
  #[serde(default = "tcp")]
  pub protocol: String,
  #[serde(default = "yes")]
  pub enabled: bool,
  #[serde(default)]
  pub hosts: Vec<String>,
  #[serde(default)]
  pub pass_tls: bool,
  pub start_tls: Option<String>,
  #[serde(default)]
  pub alpn: Vec<String>,
  pub pool: Option<String>,
  #[serde(default)]
  pub policies: Vec<String>,
  #[serde(default)]
  pub rules: Vec<Rule>,
  #[serde(default)]
  pub keep_port: bool,
  pub idle_seconds: Option<u32>,
  pub connections: Option<u32>,
  pub connections_per_second: Option<u32>,
  pub answers: Option<u32>,
  pub answer_timeout_ms: Option<u32>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Unavailable {
  pub status: u16,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
  pub address: String,
  #[serde(default = "tcp")]
  pub protocol: String,
  pub interface: Option<String>,
  #[serde(default)]
  pub proxy_protocol: bool,
  pub backlog: Option<u32>,
  pub keepalive: Option<bool>,
  pub receive_buffer: Option<u32>,
  pub send_buffer: Option<u32>,
  pub http2: Option<bool>,
  pub http3: Option<bool>,
  pub http3_port: Option<u16>,
  pub tls: Option<Tls>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Quic {
  pub address_check: String,
  pub connections_per_client: u32,
  pub server_id: Option<String>,
  pub server_id_key: Option<String>,
  pub server_id_rotation: u8,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
  pub name: String,
  pub certificate: Option<String>,
  pub key: Option<String>,
  pub ocsp: Option<String>,
  #[serde(default)]
  pub hosts: Vec<String>,
  /// Who gets it, whatever it says itself.
  #[serde(default)]
  pub serve: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acme {
  pub folder: String,
  pub terms_agreed: bool,
  pub contact: Option<String>,
  #[serde(default = "lets_encrypt")]
  pub directory: String,
  pub authorities: Option<String>,
  pub dns_command: Option<String>,
  #[serde(default = "thirty")]
  pub dns_seconds: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
  pub certificates: Vec<String>,
  #[serde(default = "oldest_tls")]
  pub min_version: String,
  pub client_certificates: Option<ClientCertificates>,
  #[serde(default = "preferred")]
  pub post_quantum: String,
  #[serde(default)]
  pub early_data: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientCertificates {
  pub authorities: String,
  #[serde(default = "yes")]
  pub required: bool,
  #[serde(default = "yes")]
  pub verify: bool,
  pub revoked: Option<String>,
  #[serde(default)]
  pub post_quantum_certificates: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
  pub path: Option<String>,
  #[serde(default)]
  pub exact: bool,
  pub matches: Option<String>,
  pub except: Option<String>,
  #[serde(default)]
  pub before_matches: bool,
  #[serde(default)]
  pub internal: bool,
  pub name: Option<String>,
  pub pool: Option<String>,
  pub files: Option<TextOr<FilesTable>>,
  #[serde(default)]
  pub policies: Vec<String>,
  #[serde(default)]
  pub rules: Vec<Rule>,
  #[serde(default)]
  pub strip_prefix: bool,
  pub idle_seconds: Option<u32>,
  pub max_request_bytes: Option<u64>,
  #[serde(default = "yes")]
  pub compression: bool,
  #[serde(default)]
  pub buffer: Buffering,
  #[serde(default)]
  pub webtransport: WebTransport,
  pub webrtc: Option<String>,
  pub mqtt: Option<String>,
  pub ai: Option<String>,
  pub mcp: Option<String>,
  pub dns: Option<String>,
  #[serde(default)]
  pub admin: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesTable {
  pub folder: String,
  #[serde(default = "index")]
  pub index: OneOrMany,
  #[serde(default)]
  pub endings: Vec<String>,
  pub fallback: Option<String>,
  pub otherwise: Option<String>,
  #[serde(default)]
  pub packed: Vec<String>,
  #[serde(default)]
  pub listing: bool,
  #[serde(default)]
  pub hidden: bool,
  #[serde(default = "utf_8")]
  pub charset: String,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebRtc {
  pub name: String,
  pub listen: String,
  pub public: Option<OneOrMany>,
  #[serde(default = "calls")]
  pub calls: u32,
  #[serde(default = "calls_per_client")]
  pub calls_per_client: u32,
  #[serde(default = "paths_per_call")]
  pub paths_per_call: u32,
  #[serde(default = "a_minute")]
  pub silence_seconds: u32,
  pub relay: Option<Relay>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
  pub listen: OneOrMany,
  pub urls: OneOrMany,
  pub secret_file: Option<String>,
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
#[derive(Deserialize)]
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

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionLimits {
  pub streams: u32,
  pub datagrams_per_second: Option<u32>,
  pub idle_seconds: u32,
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

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Buffering {
  pub request_bytes: u32,
  pub answer_bytes: u32,
  pub answer_disk_bytes: u64,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Compression {
  pub codings: Vec<String>,
  pub min_bytes: u64,
  pub types: Vec<String>,
  pub private: bool,
  pub unpack: bool,
}

impl Default for Compression {
  fn default() -> Self {
    let all = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
    Self {
      codings: all(&["zstd", "br", "gzip"]),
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
  pub name: String,
  pub servers: Vec<TextOr<Server>>,
  #[serde(default = "round_robin")]
  pub balance: String,
  pub hash: Option<String>,
  pub sticky: Option<Sticky>,
  pub health: Option<Health>,
  #[serde(default)]
  pub passive: Passive,
  #[serde(default)]
  pub retry: Retry,
  pub queue: Option<Queue>,
  pub adaptive: Option<Adaptive>,
  pub failing: Option<Failing>,
  #[serde(default)]
  pub slow_start_seconds: u32,
  #[serde(default = "one")]
  pub min_available: u32,
  pub send_proxy_protocol: Option<String>,
  pub http2: Option<bool>,
  #[serde(default)]
  pub http3: PoolHttp3,
  pub tls: Option<PoolTls>,
  #[serde(default = "ten")]
  pub resolve_seconds: u32,
  pub source: Option<OneOrMany>,
  pub agent: Option<Agent>,
  pub picker: Option<ai::Picker>,
  pub fastcgi: Option<FastCgi>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FastCgi {
  pub folder: String,
  #[serde(default)]
  pub follow_links: bool,
  pub script: Option<String>,
  #[serde(default = "index_php")]
  pub index: String,
  #[serde(default = "php")]
  pub ending: String,
  #[serde(default)]
  pub params: BTreeMap<String, String>,
  #[serde(default)]
  pub keep: u32,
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
#[derive(Deserialize)]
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
  pub port: u16,
  #[serde(default = "five")]
  pub interval_seconds: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
  pub address: String,
  #[serde(default = "one")]
  pub weight: u32,
  #[serde(default)]
  pub group: u32,
  pub connections: Option<u32>,
  #[serde(default = "enabled")]
  pub state: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolTls {
  pub name: Option<String>,
  #[serde(default)]
  pub names: Vec<String>,
  pub authorities: Option<String>,
  #[serde(default = "yes")]
  pub verify: bool,
  pub certificate: Option<String>,
  pub key: Option<String>,
  #[serde(default = "oldest_tls")]
  pub min_version: String,
  #[serde(default = "preferred")]
  pub post_quantum: String,
  #[serde(default)]
  pub post_quantum_certificates: bool,
  #[serde(default)]
  pub alpn: Vec<String>,
  pub start_tls: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sticky {
  pub by: String,
  pub cookie: Option<String>,
  pub seconds: Option<u32>,
  #[serde(default = "entries")]
  pub entries: u32,
  #[serde(default)]
  pub refuse_when_down: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
  pub path: Option<String>,
  pub grpc: Option<String>,
  pub host: Option<String>,
  pub statuses: Option<String>,
  pub protocol: Option<String>,
  pub send: Option<String>,
  pub expect: Option<String>,
  pub dns: Option<String>,
  #[serde(default)]
  pub mqtt: bool,
  pub command: Option<String>,
  #[serde(default = "five")]
  pub interval_seconds: u32,
  #[serde(default = "two")]
  pub timeout_seconds: u32,
  #[serde(default = "two")]
  pub rise: u32,
  #[serde(default = "three")]
  pub fall: u32,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Passive {
  pub failures: u32,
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

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Retry {
  pub attempts: u32,
  pub within_seconds: u32,
  pub percent: u32,
  pub statuses: Vec<u16>,
  pub again: bool,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adaptive {
  #[serde(default = "one")]
  pub min: u32,
  #[serde(default = "thousand")]
  pub max: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failing {
  pub percent: u32,
  #[serde(default = "ten")]
  pub seconds: u32,
  #[serde(default = "twenty")]
  pub requests: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Queue {
  pub length: u32,
  pub timeout_seconds: u32,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
  pub connections: u32,
  pub udp_sessions: u32,
  pub header_timeout_seconds: u32,
  pub connect_timeout_seconds: u32,
  pub idle_timeout_seconds: u32,
  pub shutdown_timeout_seconds: u32,
  pub max_request_bytes: u64,
  pub inspect_bytes: u32,
  pub buffer_folder: String,
}

impl Default for Limits {
  fn default() -> Self {
    Self {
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
