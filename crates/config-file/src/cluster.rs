//! The part of the config file about gateways that work together, as it is written.

use std::collections::BTreeMap;

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cluster {
  pub listen: Option<String>,
  pub secret_file: String,
  #[serde(default)]
  pub members: Vec<Member>,
  pub members_from: Option<String>,
  #[serde(default = "three")]
  pub silence_seconds: u32,
  #[serde(default = "yes")]
  pub same_config: bool,
  #[serde(default)]
  pub addresses: Vec<SharedAddress>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedAddress {
  pub address: String,
  pub interface: String,
  pub first: Option<String>,
  #[serde(default)]
  pub gateways: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
  pub name: String,
  pub address: String,
  /// What the config means on this gateway by `${gateway.<name>}`.
  #[serde(default)]
  pub values: BTreeMap<String, String>,
}

fn yes() -> bool {
  true
}

fn three() -> u32 {
  3
}
