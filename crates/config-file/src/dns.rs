//! The part of the config file about DNS and the places where a service runs, as it is written.

use serde::Deserialize;

use crate::OneOrMany;
use crate::rule::Rule;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
  pub name: String,
  /// None for one that only answers over HTTPS.
  pub listen: Option<OneOrMany>,
  #[serde(default = "yes")]
  pub enabled: bool,
  pub zones: Option<Vec<String>>,
  pub pool: Option<String>,
  pub clients: Option<Vec<String>>,
  #[serde(default)]
  pub policies: Vec<String>,
  #[serde(default)]
  pub rules: Vec<Rule>,
  #[serde(default)]
  pub cache: DnsCache,
  #[serde(default = "twenty")]
  pub same_answers_per_second: u32,
  #[serde(default = "a_second")]
  pub answer_timeout_ms: u32,
  #[serde(default = "ten")]
  pub idle_seconds: u32,
  pub connections: Option<u32>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsCache {
  pub memory_mb: u32,
  pub least_seconds: u32,
  pub most_seconds: u32,
  pub stale_seconds: u32,
}

impl Default for DnsCache {
  fn default() -> Self {
    Self {
      memory_mb: 32,
      least_seconds: 0,
      most_seconds: 86_400,
      stale_seconds: 86_400,
    }
  }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsZone {
  pub name: String,
  #[serde(default)]
  pub name_servers: Vec<String>,
  pub contact: Option<String>,
  #[serde(default = "an_hour")]
  pub seconds: u32,
  pub file: Option<String>,
  pub records: Option<String>,
  #[serde(default)]
  pub names: Vec<DnsName>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsName {
  pub name: String,
  pub sites: Vec<crate::TextOr<DnsSite>>,
  #[serde(default = "thirty")]
  pub seconds: u32,
  #[serde(default)]
  pub https: Vec<String>,
  #[serde(default = "one")]
  pub answers: u32,
  #[serde(default)]
  pub stay: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsSite {
  pub site: String,
  pub when: Option<String>,
  #[serde(default = "one")]
  pub weight: u32,
  #[serde(default)]
  pub group: u32,
}

/// One place where the services run, such as a data center.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
  pub name: String,
  pub addresses: Vec<String>,
  #[serde(default)]
  pub pools: Vec<String>,
  #[serde(default)]
  pub gateways: Vec<String>,
  #[serde(default = "yes")]
  pub enabled: bool,
}

fn yes() -> bool {
  true
}

fn one() -> u32 {
  1
}

fn ten() -> u32 {
  10
}

fn twenty() -> u32 {
  20
}

fn thirty() -> u32 {
  30
}

fn an_hour() -> u32 {
  3600
}

fn a_second() -> u32 {
  1000
}
