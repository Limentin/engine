//! The part of the config file about who may come in, as it is written.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Deserialize;

use crate::OneOrMany;

/// Whose tokens count.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Tokens {
  /// Its name, for rules.
  pub name: String,
  /// Who makes them, letter by letter as in the token.
  pub issuer: String,
  /// Whom they are for. Without it, tokens for other services count too.
  pub audience: Option<OneOrMany>,
  /// A file with the public keys, as JWKS.
  pub keys_file: Option<String>,
  /// The address of the public keys. Without any of the three, the issuer says where they are.
  pub keys_url: Option<String>,
  /// A file with a shared secret, for HS256.
  pub secret_file: Option<String>,
  /// Only signatures of these kinds, such as `ES256` or `ML-DSA-65`.
  pub algorithms: Option<OneOrMany>,
  /// Only tokens with this `typ`, such as `at+jwt`.
  #[serde(rename = "type")]
  pub kind: Option<String>,
  /// Where the token is, such as `${cookie.token}`. Without it, `Authorization: Bearer`.
  pub from: Option<String>,
  /// Which value of the token is `user`.
  #[serde(default = "subject")]
  pub user: String,
  /// How far clocks may be apart.
  #[serde(default = "leeway")]
  pub leeway_seconds: u32,
  /// The file with the authorities that sign the certificate of the issuer, in PEM.
  pub authorities: Option<String>,
}

/// An identity provider where people sign in, with OpenID Connect.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignIn {
  /// Its name, for rules.
  pub name: String,
  /// The address of the provider, letter by letter as it writes it.
  pub issuer: String,
  /// The name that the gateway has there.
  pub client_id: String,
  /// A file with its secret.
  pub client_secret_file: Option<String>,
  /// What to ask the provider for.
  #[serde(default = "scopes")]
  pub scopes: Vec<String>,
  /// More words for the page of the provider, such as `{ prompt = "login" }`.
  #[serde(default)]
  pub ask: BTreeMap<String, String>,
  /// The path that the gateway keeps for itself. The provider sends people back to `<path>/done`.
  #[serde(default = "path")]
  pub path: String,
  /// The name of the cookie.
  #[serde(default = "cookie")]
  pub cookie: String,
  /// Which value of the provider is `user`.
  #[serde(default = "subject")]
  pub user: String,
  /// Asks the provider for more values.
  #[serde(default)]
  pub user_info: bool,
  /// A session ends when nobody used it for so long.
  #[serde(default = "eight_hours")]
  pub idle_minutes: u32,
  /// Any session ends after so long.
  #[serde(default = "a_day")]
  pub longest_hours: u32,
  /// The most sessions.
  #[serde(default = "sessions")]
  pub sessions: u32,
  /// The server gets the token of the user.
  #[serde(default)]
  pub pass_token: bool,
  /// The file with the authorities that sign the certificate of the provider, in PEM.
  pub authorities: Option<String>,
}

/// Keys for programs.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiKeys {
  /// Its name, for rules.
  pub name: String,
  /// The file with the lines that `limentin key` writes.
  pub file: String,
  /// Where the key is, such as `${query.key}`. Without it, the header `X-API-Key`.
  pub from: Option<String>,
  /// How much a key may ask for, by the name of its plan.
  #[serde(default)]
  pub plans: BTreeMap<String, Plan>,
  /// A file that remembers what was used after a restart.
  pub usage_file: Option<String>,
}

/// How much a key may ask for.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Plan {
  /// So many requests.
  pub requests: u32,
  /// In what time.
  #[schemars(extend("enum" = ["minute", "hour", "day", "month"]))]
  pub per: String,
}

/// A secret that a server gets. It comes from a file, or from an identity provider that gives a
/// token for it.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
  /// Its name, for rules.
  pub name: String,
  /// The header that it goes into.
  #[serde(default = "authorization")]
  pub header: String,
  /// A file with a fixed value.
  pub value_file: Option<String>,
  /// What stands before the value, such as `Bearer `.
  #[serde(default)]
  pub before: String,
  /// Instead: a name, with `password_file`.
  pub user: Option<String>,
  /// A file with the password.
  pub password_file: Option<String>,
  /// Instead: where the gateway gets a token, and a new one in time.
  pub token_url: Option<String>,
  /// The name that the gateway has there.
  pub client_id: Option<String>,
  /// A file with its secret.
  pub client_secret_file: Option<String>,
  /// What to ask for.
  #[serde(default)]
  pub scopes: Vec<String>,
  /// More words for that request.
  #[serde(default)]
  pub ask: BTreeMap<String, String>,
  /// The file with the authorities that sign the certificate there, in PEM.
  pub authorities: Option<String>,
}

/// A sign-in for some requests.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UseSignIn {
  /// The name of a `sign_ins`.
  #[serde(rename = "in")]
  pub sign_in: String,
  /// Looks who it is, but lets everybody in.
  #[serde(default)]
  pub optional: bool,
}

/// Only lets signed addresses in.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedLink {
  /// The file with the secret, up to four lines with the newest first.
  pub secret_file: String,
  /// Whom a link is for, such as `${client}`.
  #[serde(rename = "for")]
  pub whom: Option<String>,
}

/// Which other websites may read the answers in a browser.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Cors {
  /// The websites, such as `https://app.example.com` or `https://*.example.org`.
  pub origins: OneOrMany,
  /// The methods that they may use.
  #[serde(default = "simple_methods")]
  pub methods: Vec<String>,
  /// The headers that they may send.
  #[serde(default)]
  pub headers: Vec<String>,
  /// The headers of answers that they may read.
  #[serde(default)]
  pub show_headers: Vec<String>,
  /// With the cookies of the visitor.
  #[serde(default)]
  pub credentials: bool,
  /// How long a browser remembers it.
  #[serde(default = "ten_minutes")]
  pub seconds: u32,
}

/// Refuses forms and WebSockets of other websites.
#[derive(Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Csrf {
  /// Websites that may, such as `https://shop.example.com`.
  pub trusted: Vec<String>,
}

/// Headers that every page should have. An answer that has one already keeps its own.
#[derive(Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityHeaders {
  /// How long browsers only come over HTTPS. 0 leaves it out.
  pub https_only_days: Option<u32>,
  /// Who may show the page in a frame.
  pub frames: Option<String>,
  /// What other websites learn about where a visitor comes from.
  pub referrer: Option<String>,
  /// Where a page may load things from (`Content-Security-Policy`).
  pub content: Option<String>,
  /// What a page may use, such as the camera (`Permissions-Policy`).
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
