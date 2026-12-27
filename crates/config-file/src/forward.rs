//! The part of the config file about forward proxies, as it is written.

use schemars::JsonSchema;
use serde::Deserialize;

use crate::rule::Rule;
use crate::{OneOrMany, PoolTls};

/// The way out. Nothing is allowed until it is listed.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForwardProxy {
  /// Its name, for logs and metrics.
  pub name: String,
  /// Where it listens.
  pub listen: OneOrMany,
  /// With `false`, it takes no connections.
  #[serde(default = "yes")]
  pub enabled: bool,
  /// `http`, `socks5` or both.
  #[serde(default = "http")]
  pub protocols: Vec<String>,
  /// For clients that know nothing of a proxy: how the network brings their connections here. Linux
  /// only.
  #[schemars(extend("enum" = ["redirect", "tproxy"]))]
  pub transparent: Option<String>,
  /// Networks that may use it.
  pub clients: Vec<String>,
  /// A file as `htpasswd -B` writes it.
  pub passwords: Option<String>,
  /// The name of `tokens`.
  pub tokens: Option<String>,
  /// A certificate of the client is enough too.
  #[serde(default)]
  pub client_certificates: bool,
  /// Where clients may go. Entries that fit add up.
  #[serde(default)]
  pub allow: Vec<Allow>,
  /// Names of `policies` whose rules come before its own.
  #[serde(default)]
  pub policies: Vec<String>,
  /// What happens to each request.
  #[serde(default)]
  pub rules: Vec<Rule>,
  /// The addresses of this computer that connections leave from.
  pub source: Option<OneOrMany>,
  /// Another proxy, for everything without `direct`.
  pub next: Option<NextProxy>,
  /// The most connections at the same time.
  pub connections: Option<u32>,
  /// The most new connections in a second.
  pub connections_per_second: Option<u32>,
  /// The most connections of one address, or of one `/64` with IPv6.
  #[serde(default = "per_client")]
  pub connections_per_client: u32,
  /// A tunnel ends when nothing moved for so long.
  #[serde(default = "ten_minutes")]
  pub idle_seconds: u32,
  /// The same for UDP.
  #[serde(default = "two_minutes")]
  pub udp_idle_seconds: u32,
}

/// Where clients may go.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Allow {
  /// Names, such as `*.example.com`, or networks.
  pub to: OneOrMany,
  /// The ports, such as `443` or `"8000-8080"`.
  #[serde(default = "web_ports")]
  pub ports: Vec<Port>,
  /// Only for these networks.
  #[serde(default)]
  pub clients: Vec<String>,
  /// Only for these users.
  #[serde(default)]
  pub users: Vec<String>,
  /// Networks inside that a name may lead to. Without it, only the public internet.
  #[serde(default)]
  pub private: Vec<String>,
  /// Also UDP, for HTTP/3 and calls.
  #[serde(default)]
  pub udp: bool,
  /// Not over `next`.
  #[serde(default)]
  pub direct: bool,
}

/// `443`, or `"8000-8080"`.
#[derive(Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum Port {
  One(u16),
  Range(String),
}

/// Another proxy that connections go through.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NextProxy {
  /// Its address.
  pub address: String,
  /// Talks TLS to it.
  pub tls: Option<PoolTls>,
  /// The name that the gateway has there.
  pub user: Option<String>,
  /// A file with the password.
  pub password_file: Option<String>,
}

fn yes() -> bool {
  true
}
fn http() -> Vec<String> {
  vec!["http".to_owned()]
}
fn web_ports() -> Vec<Port> {
  vec![Port::One(80), Port::One(443)]
}
fn per_client() -> u32 {
  1000
}
fn ten_minutes() -> u32 {
  600
}
fn two_minutes() -> u32 {
  120
}
