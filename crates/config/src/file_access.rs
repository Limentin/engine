//! The part of the config file about who may come in, as it is written.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::file::OneOrMany;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tokens {
  pub name: String,
  pub issuer: String,
  pub audience: Option<OneOrMany>,
  pub keys_file: Option<String>,
  pub keys_url: Option<String>,
  pub secret_file: Option<String>,
  pub algorithms: Option<OneOrMany>,
  #[serde(rename = "type")]
  pub kind: Option<String>,
  pub from: Option<String>,
  #[serde(default = "subject")]
  pub user: String,
  #[serde(default = "leeway")]
  pub leeway_seconds: u32,
  pub authorities: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignIn {
  pub name: String,
  pub issuer: String,
  pub client_id: String,
  pub client_secret_file: Option<String>,
  #[serde(default = "scopes")]
  pub scopes: Vec<String>,
  #[serde(default)]
  pub ask: BTreeMap<String, String>,
  #[serde(default = "path")]
  pub path: String,
  #[serde(default = "cookie")]
  pub cookie: String,
  #[serde(default = "subject")]
  pub user: String,
  #[serde(default)]
  pub user_info: bool,
  #[serde(default = "eight_hours")]
  pub idle_minutes: u32,
  #[serde(default = "a_day")]
  pub longest_hours: u32,
  #[serde(default = "sessions")]
  pub sessions: u32,
  #[serde(default)]
  pub pass_token: bool,
  pub authorities: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeys {
  pub name: String,
  pub file: String,
  pub from: Option<String>,
  #[serde(default)]
  pub plans: BTreeMap<String, Plan>,
  pub usage_file: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
  pub requests: u32,
  pub per: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
  pub name: String,
  #[serde(default = "authorization")]
  pub header: String,
  pub value_file: Option<String>,
  #[serde(default)]
  pub before: String,
  pub user: Option<String>,
  pub password_file: Option<String>,
  pub token_url: Option<String>,
  pub client_id: Option<String>,
  pub client_secret_file: Option<String>,
  #[serde(default)]
  pub scopes: Vec<String>,
  #[serde(default)]
  pub ask: BTreeMap<String, String>,
  pub authorities: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UseSignIn {
  #[serde(rename = "in")]
  pub sign_in: String,
  #[serde(default)]
  pub optional: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedLink {
  pub secret_file: String,
  #[serde(rename = "for")]
  pub whom: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cors {
  pub origins: OneOrMany,
  #[serde(default = "simple_methods")]
  pub methods: Vec<String>,
  #[serde(default)]
  pub headers: Vec<String>,
  #[serde(default)]
  pub show_headers: Vec<String>,
  #[serde(default)]
  pub credentials: bool,
  #[serde(default = "ten_minutes")]
  pub seconds: u32,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Csrf {
  pub trusted: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityHeaders {
  pub https_only_days: Option<u32>,
  pub frames: Option<String>,
  pub referrer: Option<String>,
  pub content: Option<String>,
  pub features: Option<String>,
}

fn subject() -> String {
  "sub".to_owned()
}
fn leeway() -> u32 {
  30
}
fn scopes() -> Vec<String> {
  ["openid", "profile", "email"].map(str::to_owned).to_vec()
}
fn path() -> String {
  "/.sign-in".to_owned()
}
fn cookie() -> String {
  "sign-in".to_owned()
}
fn eight_hours() -> u32 {
  8 * 60
}
fn a_day() -> u32 {
  24
}
fn sessions() -> u32 {
  100_000
}
fn authorization() -> String {
  "authorization".to_owned()
}
fn simple_methods() -> Vec<String> {
  ["GET", "HEAD", "POST"].map(str::to_owned).to_vec()
}
fn ten_minutes() -> u32 {
  600
}
