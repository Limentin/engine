//! The parts of the file that are about attacks and bots.

use std::collections::BTreeMap;

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
  pub name: String,
  #[serde(default = "watch")]
  pub mode: String,
  /// The OWASP rules. Without them, only `own_rules` and `api` count.
  #[serde(default = "yes")]
  pub attacks: bool,
  /// Instead of the rules that come with the gateway.
  pub rules_folder: Option<String>,
  #[serde(default)]
  pub own_rules: Vec<String>,
  #[serde(default = "one")]
  pub level: u32,
  pub watch_level: Option<u32>,
  #[serde(default = "five")]
  pub score: u32,
  #[serde(default = "methods")]
  pub methods: Vec<String>,
  #[serde(default)]
  pub types: Vec<String>,
  /// For rules that ask for them, such as `max_num_args`.
  #[serde(default)]
  pub settings: BTreeMap<String, u32>,
  #[serde(default = "body_kb")]
  pub body_kb: u32,
  #[serde(default = "refuse")]
  pub longer: String,
  #[serde(default = "wait_ms")]
  pub wait_ms: u32,
  pub answers: Option<Answers>,
  pub api: Option<Api>,
  #[serde(default, rename = "except")]
  pub exceptions: Vec<Exception>,
  #[serde(default)]
  pub mask: Vec<String>,
  pub log: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answers {
  #[serde(default = "four")]
  pub score: u32,
  #[serde(default = "answer_kb")]
  pub body_kb: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Api {
  pub file: String,
  #[serde(default)]
  pub below: String,
  #[serde(default = "refuse")]
  pub other_paths: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
  pub rule: Option<RuleName>,
  pub path: Option<String>,
  pub field: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum RuleName {
  Number(u32),
  Text(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UseFilter {
  pub name: String,
  pub mode: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bots {
  pub name: String,
  #[serde(default)]
  pub known: Vec<KnownBot>,
  #[serde(default = "yes")]
  pub challenge: bool,
  #[serde(default = "sixteen")]
  pub work_bits: u32,
  #[serde(default = "a_day")]
  pub hours: u32,
  #[serde(default = "cookie")]
  pub cookie: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownBot {
  pub name: String,
  pub agent: String,
  #[serde(default)]
  pub networks: Vec<String>,
  #[serde(default)]
  pub files: Vec<String>,
}

fn watch() -> String {
  "watch".to_owned()
}
fn refuse() -> String {
  "refuse".to_owned()
}
fn yes() -> bool {
  true
}
fn one() -> u32 {
  1
}
fn four() -> u32 {
  4
}
fn five() -> u32 {
  5
}
fn sixteen() -> u32 {
  16
}
fn a_day() -> u32 {
  24
}
fn body_kb() -> u32 {
  1024
}
fn answer_kb() -> u32 {
  512
}
fn wait_ms() -> u32 {
  5000
}
fn cookie() -> String {
  "visit".to_owned()
}
fn methods() -> Vec<String> {
  let usual = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
  usual.map(str::to_owned).to_vec()
}
