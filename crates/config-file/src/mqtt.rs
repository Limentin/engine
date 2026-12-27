//! The part of the config file about connected devices, as it is written.

use schemars::JsonSchema;
use serde::Deserialize;

use crate::OneOrMany;
use crate::rule::Rule;

/// Connected devices and their brokers.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Mqtt {
  /// Its name, for logs and routes.
  pub name: String,
  /// Where devices come in. None for one that is only behind a route.
  pub listen: Option<OneOrMany>,
  /// With `false`, it takes no devices.
  #[serde(default = "yes")]
  pub enabled: bool,
  /// The brokers.
  pub pool: Option<String>,
  /// What leads a device to its broker.
  #[serde(default = "client")]
  #[schemars(extend("enum" = ["client", "user"]))]
  pub same_broker_by: String,
  /// A file as `htpasswd -B` writes it.
  pub passwords: Option<String>,
  /// The name of `tokens`, which devices send as their password.
  pub tokens: Option<String>,
  /// The only name that a device may use, such as `${tls.client_name}`.
  pub client_is: Option<String>,
  /// What brokers hear instead of the name and the password of the device.
  pub broker_login: Option<BrokerLogin>,
  /// What devices may do. The first that fits counts, and one that fits none is refused.
  #[serde(default)]
  pub groups: Vec<Group>,
  /// Names of `policies` whose rules come before its own.
  #[serde(default)]
  pub policies: Vec<String>,
  /// They run once, when a device has said who it is.
  #[serde(default)]
  pub rules: Vec<Rule>,
  /// The most devices at the same time.
  pub connections: Option<u32>,
  /// The most new devices in a second.
  pub connections_per_second: Option<u32>,
  /// For devices that don't promise to say something in time.
  #[serde(default = "hour")]
  pub silence_seconds: u32,
  /// Devices leave a broker one after the other in this time.
  #[serde(default = "minute")]
  pub drain_seconds: u32,
  /// The longest message.
  #[serde(default = "quarter_megabyte")]
  pub largest_message_bytes: u32,
}

/// Who the gateway is for brokers.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrokerLogin {
  /// The name, such as `gateway-${mqtt.client}`.
  pub user: String,
  /// A file with the password.
  pub password_file: Option<String>,
}

/// What some devices may do.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Group {
  /// Its name, for logs.
  pub name: String,
  /// Which devices, such as `mqtt.client starts_with 'sensor-'`.
  pub when: Option<String>,
  /// Topics that they may write to. Without it, all.
  pub publish: Option<Vec<String>>,
  /// Topics that they may listen to. Without it, all.
  pub subscribe: Option<Vec<String>>,
  /// The most messages in a second. The gateway then reads slower.
  pub messages_per_second: Option<u32>,
  /// The longest message.
  pub largest_message_bytes: Option<u32>,
  /// What happens after a message on another topic.
  #[serde(default = "drop")]
  #[schemars(extend("enum" = ["drop", "disconnect"]))]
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
