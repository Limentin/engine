//! The part of the config file about AI models and their tools, as it is written.

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
  pub name: String,
  pub pool: String,
  #[serde(default = "openai")]
  pub speaks: String,
  pub key_file: Option<String>,
  #[serde(default = "version")]
  pub base_path: String,
  pub load_path: Option<String>,
  #[serde(default)]
  pub pass_headers: Vec<String>,
}

/// Chooses the servers of a pool.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Picker {
  pub pool: String,
  #[serde(default)]
  pub open: bool,
  #[serde(default = "ten")]
  pub timeout_seconds: u32,
  #[serde(default = "large")]
  pub largest_request_bytes: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ai {
  pub name: String,
  pub models: Vec<Model>,
  #[serde(default)]
  pub budgets: Vec<Budget>,
  pub usage_file: Option<String>,
  #[serde(default = "large")]
  pub largest_request_bytes: u32,
  #[serde(default = "two_minutes")]
  pub first_word_seconds: u32,
  #[serde(default = "ten_minutes")]
  pub answer_seconds: u32,
  #[serde(default)]
  pub capture_prompts: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
  pub name: String,
  #[serde(default)]
  pub aliases: Vec<String>,
  pub when: Option<String>,
  pub to: Vec<Target>,
  #[serde(default)]
  pub otherwise: Vec<Target>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
  pub provider: String,
  pub model: Option<String>,
  pub share: Option<f64>,
  pub price: Option<Price>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Price {
  pub input: f64,
  pub cached_input: Option<f64>,
  pub output: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
  pub name: String,
  pub by: String,
  pub when: Option<String>,
  pub tokens: Option<u64>,
  pub cost: Option<f64>,
  pub per: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mcp {
  pub name: String,
  pub pool: String,
  #[serde(default)]
  pub tools: Vec<Tools>,
  #[serde(default = "large")]
  pub largest_message_bytes: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tools {
  pub when: Option<String>,
  #[serde(default)]
  pub allow: Vec<String>,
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
