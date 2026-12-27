//! The part of the config file about AI models and their tools, as it is written.

use schemars::JsonSchema;
use serde::Deserialize;

/// Somebody who has AI models.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Provider {
  /// Its name, for `to` and `otherwise`.
  pub name: String,
  /// The pool with its servers.
  pub pool: String,
  /// Whose words it understands. The gateway translates.
  #[serde(default = "openai")]
  #[schemars(extend("enum" = ["openai", "anthropic"]))]
  pub speaks: String,
  /// A file with the key that the gateway adds.
  pub key_file: Option<String>,
  /// What stands before `/chat/completions` there.
  #[serde(default = "version")]
  pub base_path: String,
  /// Where its servers say how busy they are, such as `/metrics`.
  pub load_path: Option<String>,
  /// Headers of clients that may go on to it.
  #[serde(default)]
  pub pass_headers: Vec<String>,
}

/// Chooses the servers of a pool.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Picker {
  /// The pool with the program that chooses.
  pub pool: String,
  /// Goes on without it when it doesn't answer.
  #[serde(default)]
  pub open: bool,
  /// How long it may take.
  #[serde(default = "ten")]
  pub timeout_seconds: u32,
  /// The longest request that it gets to see.
  #[serde(default = "large")]
  pub largest_request_bytes: u32,
}

/// AI models behind one address.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Ai {
  /// Its name, for routes.
  pub name: String,
  /// The models that clients can ask for.
  pub models: Vec<Model>,
  /// How much each user may use.
  #[serde(default)]
  pub budgets: Vec<Budget>,
  /// A file that remembers what was used after a restart.
  pub usage_file: Option<String>,
  /// The longest request.
  #[serde(default = "large")]
  pub largest_request_bytes: u32,
  /// How long somebody may take for the first word before the next one is asked.
  #[serde(default = "two_minutes")]
  pub first_word_seconds: u32,
  /// How long a whole answer may take.
  #[serde(default = "ten_minutes")]
  pub answer_seconds: u32,
  /// Prompts can be in logs and captures.
  #[serde(default)]
  pub capture_prompts: bool,
}

/// A model that clients can ask for.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Model {
  /// The name that clients use.
  pub name: String,
  /// Other names for it. `gpt-*` stands for all that begin like this.
  #[serde(default)]
  pub aliases: Vec<String>,
  /// Only for requests for which this holds.
  pub when: Option<String>,
  /// Who answers. With several, `share` says who gets how much.
  pub to: Vec<Target>,
  /// Who answers when none of `to` can, one after the other.
  #[serde(default)]
  pub otherwise: Vec<Target>,
}

/// A model of a provider.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Target {
  /// The name of an `ai_providers`.
  pub provider: String,
  /// The name that the model has there.
  pub model: Option<String>,
  /// Its share in percent.
  pub share: Option<f64>,
  /// What it costs, for budgets.
  pub price: Option<Price>,
}

/// The price of a million tokens, in whatever money you think in.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Price {
  /// Of what goes in.
  pub input: f64,
  /// Of what goes in and was there already.
  pub cached_input: Option<f64>,
  /// Of what comes out.
  pub output: f64,
}

/// How much each user may use.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Budget {
  /// Its name, for logs.
  pub name: String,
  /// Who is counted apart, such as `${user}`. For `${client}` with IPv6, all addresses of a `/64`
  /// are one client.
  pub by: String,
  /// Only counts requests for which this holds.
  pub when: Option<String>,
  /// So many tokens.
  pub tokens: Option<u64>,
  /// So much money.
  pub cost: Option<f64>,
  /// In what time.
  #[schemars(extend("enum" = ["minute", "hour", "day", "month"]))]
  pub per: String,
}

/// Tools that AI models can call.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Mcp {
  /// Its name, for routes.
  pub name: String,
  /// The pool with the servers that have the tools.
  pub pool: String,
  /// Who may use which. The first that fits counts.
  #[serde(default)]
  pub tools: Vec<Tools>,
  /// The longest message.
  #[serde(default = "large")]
  pub largest_message_bytes: u32,
}

/// Which tools somebody may use.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Tools {
  /// For whom, such as `user == 'research'`.
  pub when: Option<String>,
  /// The tools, such as `read_*`.
  #[serde(default)]
  pub allow: Vec<String>,
  /// Tools of these that are left out.
  #[serde(default)]
  pub deny: Vec<String>,
}

fn openai() -> String {
  "openai".to_owned()
}
fn version() -> String {
  "/v1".to_owned()
}
fn large() -> u32 {
  32 * 1024 * 1024
}
fn two_minutes() -> u32 {
  120
}
fn ten() -> u32 {
  10
}

fn ten_minutes() -> u32 {
  600
}
