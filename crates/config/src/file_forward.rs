//! The part of the config file about forward proxies, as it is written.

use serde::Deserialize;

use crate::file::{OneOrMany, PoolTls};
use crate::file_rule::Rule;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardProxy {
  pub name: String,
  pub listen: OneOrMany,
  #[serde(default = "yes")]
  pub enabled: bool,
  #[serde(default = "http")]
  pub protocols: Vec<String>,
  pub transparent: Option<String>,
  pub clients: Vec<String>,
  pub passwords: Option<String>,
  pub tokens: Option<String>,
  #[serde(default)]
  pub client_certificates: bool,
  #[serde(default)]
  pub allow: Vec<Allow>,
  #[serde(default)]
  pub policies: Vec<String>,
  #[serde(default)]
  pub rules: Vec<Rule>,
  pub source: Option<OneOrMany>,
  pub next: Option<NextProxy>,
  pub connections: Option<u32>,
  pub connections_per_second: Option<u32>,
  #[serde(default = "per_client")]
  pub connections_per_client: u32,
  #[serde(default = "ten_minutes")]
  pub idle_seconds: u32,
  #[serde(default = "two_minutes")]
  pub udp_idle_seconds: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allow {
  pub to: OneOrMany,
  #[serde(default = "web_ports")]
  pub ports: Vec<Port>,
  #[serde(default)]
  pub clients: Vec<String>,
  #[serde(default)]
  pub users: Vec<String>,
  #[serde(default)]
  pub private: Vec<String>,
  #[serde(default)]
  pub udp: bool,
  #[serde(default)]
  pub direct: bool,
}

/// `443`, or `"8000-8080"`.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Port {
  One(u16),
  Range(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NextProxy {
  pub address: String,
  pub tls: Option<PoolTls>,
  pub user: Option<String>,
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
