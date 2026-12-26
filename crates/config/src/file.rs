//! The file as it is written, before any check.

use std::fmt;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
  pub virtual_servers: Vec<VirtualServer>,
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
  pub admin: Admin,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Admin {
  pub socket: Option<String>,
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
  pub routes: Vec<Route>,
  pub concurrent_requests: Option<u32>,
  pub requests_per_second: Option<u32>,
  #[serde(default)]
  pub unavailable: Unavailable,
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
  #[serde(default)]
  pub proxy_protocol: bool,
  #[serde(default = "backlog")]
  pub backlog: u32,
  #[serde(default = "yes")]
  pub keepalive: bool,
  pub receive_buffer: Option<u32>,
  pub send_buffer: Option<u32>,
  pub http2: Option<bool>,
  pub tls: Option<Tls>,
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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientCertificates {
  pub authorities: String,
  #[serde(default = "yes")]
  pub required: bool,
  pub revoked: Option<String>,
  #[serde(default)]
  pub post_quantum_certificates: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
  pub path: String,
  pub pool: String,
  #[serde(default)]
  pub strip_prefix: bool,
  pub idle_seconds: Option<u32>,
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
  #[serde(default)]
  pub slow_start_seconds: u32,
  #[serde(default = "one")]
  pub min_available: u32,
  pub send_proxy_protocol: Option<String>,
  pub http2: Option<bool>,
  pub tls: Option<PoolTls>,
  #[serde(default = "ten")]
  pub resolve_seconds: u32,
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
  #[serde(default = "good_statuses")]
  pub statuses: String,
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
  pub statuses: Vec<u16>,
}

impl Default for Retry {
  fn default() -> Self {
    Self {
      attempts: 2,
      within_seconds: 5,
      statuses: Vec::new(),
    }
  }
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
  pub header_timeout_seconds: u32,
  pub connect_timeout_seconds: u32,
  pub idle_timeout_seconds: u32,
  pub shutdown_timeout_seconds: u32,
}

impl Default for Limits {
  fn default() -> Self {
    Self {
      connections: 10_000,
      header_timeout_seconds: 30,
      connect_timeout_seconds: 5,
      idle_timeout_seconds: 60,
      shutdown_timeout_seconds: 30,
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
fn backlog() -> u32 {
  1024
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
fn good_statuses() -> String {
  "200-399".to_owned()
}

/// `"a"` or `["a", "b"]`.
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
