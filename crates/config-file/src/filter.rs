//! The parts of the file that are about attacks and bots.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Deserialize;

/// Looks for attacks in requests, with the OWASP Core Rule Set.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Filter {
  /// Its name, for rules.
  pub name: String,
  /// Whether it only writes down what it finds, or refuses it.
  #[serde(default = "watch")]
  #[schemars(extend("enum" = ["watch", "block"]))]
  pub mode: String,
  /// The OWASP rules. Without them, only `own_rules` and `api` count.
  #[serde(default = "yes")]
  pub attacks: bool,
  /// Instead of the rules that come with the gateway.
  pub rules_folder: Option<String>,
  /// Files with more rules, in the language of ModSecurity.
  #[serde(default)]
  pub own_rules: Vec<String>,
  /// From 1 to 4. A higher one finds more, and is wrong more often.
  #[serde(default = "one")]
  pub level: u32,
  /// Rules up to this level only write down what they find.
  pub watch_level: Option<u32>,
  /// Refuses from here on. One sure sign of an attack counts 5.
  #[serde(default = "five")]
  pub score: u32,
  /// The methods that are fine.
  #[serde(default = "methods")]
  pub methods: Vec<String>,
  /// Content types that are fine besides the usual ones.
  #[serde(default)]
  pub types: Vec<String>,
  /// Other settings of the rules, such as `max_num_args`.
  #[serde(default)]
  pub settings: BTreeMap<String, u32>,
  /// How much of a body it reads.
  #[serde(default = "body_kb")]
  pub body_kb: u32,
  /// What happens to a longer one.
  #[serde(default = "refuse")]
  #[schemars(extend("enum" = ["refuse", "pass"]))]
  pub longer: String,
  /// The longest that a request waits for the filter.
  #[serde(default = "wait_ms")]
  pub wait_ms: u32,
  /// Also reads answers, for errors and data that leak out.
  pub answers: Option<Answers>,
  /// Checks requests against the description of an API.
  pub api: Option<Api>,
  /// What isn't an attack. `limentin found` writes these lines.
  #[serde(default, rename = "except")]
  pub exceptions: Vec<Exception>,
  /// More names of values that the log never shows.
  #[serde(default)]
  pub mask: Vec<String>,
  /// The file that gets a line for each request with a finding, or `console`.
  pub log: Option<String>,
}

/// Reads answers, for errors and data that leak out.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Answers {
  /// Refuses from here on.
  #[serde(default = "four")]
  pub score: u32,
  /// How much of an answer it reads.
  #[serde(default = "answer_kb")]
  pub body_kb: u32,
}

/// Checks requests against the description of an API.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Api {
  /// The description, in OpenAPI 3.
  pub file: String,
  /// The path that the API is below.
  #[serde(default)]
  pub below: String,
  /// What happens to paths that aren't in it.
  #[serde(default = "refuse")]
  #[schemars(extend("enum" = ["refuse", "pass"]))]
  pub other_paths: String,
}

/// Something that isn't an attack.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Exception {
  /// The number of a rule, or a tag that stands for several. Without it, all rules.
  pub rule: Option<RuleName>,
  /// Only on this path. `*` stands for one part.
  pub path: Option<String>,
  /// Only in this place, such as `value.password`.
  pub field: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum RuleName {
  Number(u32),
  Text(String),
}

/// A filter for some requests.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UseFilter {
  /// The name of a `filters`.
  pub name: String,
  /// Another mode for these.
  #[schemars(extend("enum" = ["watch", "block"]))]
  pub mode: Option<String>,
}

/// Keeps out programs that nobody invited.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Bots {
  /// Its name, for rules.
  pub name: String,
  /// Programs that are welcome, such as search engines.
  #[serde(default)]
  pub known: Vec<KnownBot>,
  /// Everybody else gets a page once whose script solves a riddle.
  #[serde(default = "yes")]
  pub challenge: bool,
  /// How hard the riddle is. Each one more doubles the work.
  #[serde(default = "sixteen")]
  pub work_bits: u32,
  /// How long the answer counts.
  #[serde(default = "a_day")]
  pub hours: u32,
  /// The name of the cookie with the answer.
  #[serde(default = "cookie")]
  pub cookie: String,
}

/// A program that is welcome.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KnownBot {
  /// Its name, for logs.
  pub name: String,
  /// What its `User-Agent` has in it.
  pub agent: String,
  /// The networks that it comes from. Whoever has the name but not the address is refused.
  #[serde(default)]
  pub networks: Vec<String>,
  /// Files with these networks, as search engines publish them.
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
