//! The part of the config file about gateways that work together, as it is written.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Deserialize;

/// Gateways that work as one.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Cluster {
  /// Where they talk to each other, if that isn't the address in `members`.
  pub listen: Option<String>,
  /// The file with the secret that they share, up to four lines with the newest first.
  pub secret_file: String,
  /// All of them, with this one.
  #[serde(default)]
  pub members: Vec<Member>,
  /// Instead: a name in DNS that stands for all of them, with the port.
  pub members_from: Option<String>,
  /// One is gone when nothing came from it for so long.
  #[serde(default = "three")]
  pub silence_seconds: u32,
  /// With `false`, each gets its config from elsewhere.
  #[serde(default = "yes")]
  pub same_config: bool,
  /// Addresses that one of them has, and the next one when that one is gone. Linux only.
  #[serde(default)]
  pub addresses: Vec<SharedAddress>,
}

/// An address that one of the gateways has.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SharedAddress {
  /// The address with its network, such as `192.0.2.10/24`.
  pub address: String,
  /// The network interface, such as `eth0`.
  pub interface: String,
  /// The gateway that gets it back as soon as it can.
  pub first: Option<String>,
  /// Only these can have it.
  #[serde(default)]
  pub gateways: Vec<String>,
}

/// One of the gateways.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Member {
  /// Its name, as in `--name`.
  pub name: String,
  /// Its address and port, over TCP and UDP.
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
