//! The part of the config file about DNS and the places where a service runs, as it is written.

use schemars::JsonSchema;
use serde::Deserialize;

use crate::OneOrMany;
use crate::rule::Rule;

/// Answers questions of DNS.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Dns {
  /// Its name, for logs and routes.
  pub name: String,
  /// Where it listens, over UDP and TCP. Over TLS, if that address has it. None for one that only
  /// answers over HTTPS.
  pub listen: Option<OneOrMany>,
  /// With `false`, it answers nothing.
  #[serde(default = "yes")]
  pub enabled: bool,
  /// Names of the `dns_zones` that it answers for. Without it, all.
  pub zones: Option<Vec<String>>,
  /// The servers that it asks for everything else.
  pub pool: Option<String>,
  /// Networks that may ask for everything else. Without it, those that aren't public.
  pub clients: Option<Vec<String>>,
  /// Names of `policies` whose rules come before its own.
  #[serde(default)]
  pub policies: Vec<String>,
  /// What happens to each question.
  #[serde(default)]
  pub rules: Vec<Rule>,
  /// How long answers are kept.
  #[serde(default)]
  pub cache: DnsCache,
  /// The most equal answers to one network over UDP. More are told to come over TCP.
  #[serde(default = "twenty")]
  pub same_answers_per_second: u32,
  /// How long a server may take before the next one is asked.
  #[serde(default = "a_second")]
  pub answer_timeout_ms: u32,
  /// How long a connection may be silent.
  #[serde(default = "ten")]
  pub idle_seconds: u32,
  /// The most connections at the same time.
  pub connections: Option<u32>,
}

/// How long answers are kept.
#[derive(Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct DnsCache {
  /// How much memory it takes.
  pub memory_mb: u32,
  /// At least so long, whatever the answer says.
  pub least_seconds: u32,
  /// At most so long.
  pub most_seconds: u32,
  /// Old answers for so long when no server answers.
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

/// A zone that the gateway answers for.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsZone {
  /// The name, such as `shop.example`.
  pub name: String,
  /// The names of all servers that answer for it.
  #[serde(default)]
  pub name_servers: Vec<String>,
  /// Who takes care of it, such as `hostmaster@shop.example`.
  pub contact: Option<String>,
  /// How long others may keep an answer that says nothing about it.
  #[serde(default = "an_hour")]
  pub seconds: u32,
  /// A zone file.
  pub file: Option<String>,
  /// Instead: the lines of a zone file.
  pub records: Option<String>,
  /// Names that lead to `sites`.
  #[serde(default)]
  pub names: Vec<DnsName>,
}

/// A name that leads to a site that works.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsName {
  /// The name in the zone. `@` is the zone itself.
  pub name: String,
  /// The sites. The name of one is enough.
  pub sites: Vec<crate::TextOr<DnsSite>>,
  /// How long others may keep the answer.
  #[serde(default = "thirty")]
  pub seconds: u32,
  /// Protocols for an HTTPS record, such as `h3` and `h2`.
  #[serde(default)]
  pub https: Vec<String>,
  /// How many sites one answer names.
  #[serde(default = "one")]
  pub answers: u32,
  /// A network keeps its site for as long as nothing changes.
  #[serde(default)]
  pub stay: bool,
}

/// A site for a name. Those whose `when` holds come first, then the lowest `group`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsSite {
  /// The name of a `sites`.
  pub site: String,
  /// For whom, such as `table.continent == 'EU'`.
  pub when: Option<String>,
  /// How much it gets compared with the others.
  #[serde(default = "one")]
  pub weight: u32,
  /// Sites with a higher number only help when all with a lower one are gone.
  #[serde(default)]
  pub group: u32,
}

/// One place where the services run, such as a data center.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Site {
  /// Its name, for `dns_zones`.
  pub name: String,
  /// Its public addresses.
  pub addresses: Vec<String>,
  /// It works while there is a server in all of these.
  #[serde(default)]
  pub pools: Vec<String>,
  /// The gateways that stand there and say so. Without any, this gateway looks by itself.
  #[serde(default)]
  pub gateways: Vec<String>,
  /// With `false`, nobody is sent there.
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
