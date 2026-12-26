//! The part of the config file about connected devices, as it is written.

use serde::Deserialize;

use crate::OneOrMany;
use crate::rule::Rule;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mqtt {
  pub name: String,
  pub listen: Option<OneOrMany>,
  #[serde(default = "yes")]
  pub enabled: bool,
  pub pool: Option<String>,
  #[serde(default = "client")]
  pub same_broker_by: String,
  pub passwords: Option<String>,
  pub tokens: Option<String>,
  pub client_is: Option<String>,
  pub broker_login: Option<BrokerLogin>,
  #[serde(default)]
  pub groups: Vec<Group>,
  #[serde(default)]
  pub policies: Vec<String>,
  #[serde(default)]
  pub rules: Vec<Rule>,
  pub connections: Option<u32>,
  pub connections_per_second: Option<u32>,
  #[serde(default = "hour")]
  pub silence_seconds: u32,
  #[serde(default = "minute")]
  pub drain_seconds: u32,
  #[serde(default = "quarter_megabyte")]
  pub largest_message_bytes: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerLogin {
  pub user: String,
  pub password_file: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
  pub name: String,
  pub when: Option<String>,
  pub publish: Option<Vec<String>>,
  pub subscribe: Option<Vec<String>>,
  pub messages_per_second: Option<u32>,
  pub largest_message_bytes: Option<u32>,
  #[serde(default = "drop")]
  pub refused_messages: String,
}

fn yes() -> bool {
  true
}
fn client() -> String {
  "client".to_owned()
}
fn drop() -> String {
  "drop".to_owned()
}
fn hour() -> u32 {
  3600
}
fn minute() -> u32 {
  60
}
fn quarter_megabyte() -> u32 {
  256 * 1024
}
