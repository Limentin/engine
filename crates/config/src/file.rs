//! The file as it is written, before any check.

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
  pub virtual_servers: Vec<VirtualServer>,
  pub pools: Vec<Pool>,
  #[serde(default)]
  pub limits: Limits,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtualServer {
  pub name: String,
  pub listen: String,
  #[serde(default)]
  pub hosts: Vec<String>,
  pub routes: Vec<Route>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
  pub path: String,
  pub pool: String,
  #[serde(default)]
  pub strip_prefix: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
  pub name: String,
  pub servers: Vec<String>,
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
