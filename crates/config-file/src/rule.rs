//! The parts of the file that rules are made of.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::access::{Cors, Csrf, SecurityHeaders, SignedLink, UseSignIn};
use crate::filter::UseFilter;
use crate::{OneOrMany, TextOr};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rule {
  pub when: Option<String>,
  pub limit: Option<OneOrMany>,
  pub password: Option<Password>,
  pub cors: Option<Cors>,
  pub csrf: Option<Csrf>,
  pub token: Option<String>,
  pub sign_in: Option<TextOr<UseSignIn>>,
  pub api_key: Option<String>,
  pub signed_link: Option<SignedLink>,
  pub credentials: Option<String>,
  pub security_headers: Option<SecurityHeaders>,
  pub bots: Option<String>,
  pub filter: Option<TextOr<UseFilter>>,
  pub ask: Option<Ask>,
  pub count: Option<OneOrMany>,
  pub headers: Headers,
  pub rewrite: Option<String>,
  pub pool: Option<String>,
  pub plugin: Option<OneOrMany>,
  pub cache: Option<TextOr<Caching>>,
  pub copy_to: Option<TextOr<Copy>>,
  pub fault: Option<Fault>,
  pub answer_headers: Headers,
  pub fix_redirects: bool,
  pub cookies: Option<Cookies>,
  pub redirect: Option<TextOr<Redirect>>,
  pub answer: Option<Answer>,
  pub fetch: Option<Fetch>,
  pub go_to: Option<String>,
  pub refuse: bool,
  pub timeouts: Option<Timeouts>,
  pub last: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Headers {
  pub remove: Vec<String>,
  pub set: BTreeMap<String, String>,
  pub add: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
  pub answer_ms: Option<u32>,
  pub try_ms: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Password {
  pub file: String,
  #[serde(default = "realm")]
  pub realm: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
  pub pool: String,
  pub path: String,
  #[serde(default)]
  pub copy_headers: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Copy {
  pub pool: String,
  #[serde(default = "all")]
  pub percent: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fault {
  #[serde(default = "all")]
  pub percent: f64,
  #[serde(default)]
  pub delay_ms: u32,
  pub status: Option<u16>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Cookies {
  pub domain: Option<String>,
  pub path: Option<String>,
  pub secure: bool,
  pub http_only: bool,
  pub same_site: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redirect {
  pub to: String,
  #[serde(default = "found")]
  pub status: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
  pub status: Option<u16>,
  pub text: Option<String>,
  pub file: Option<String>,
  #[serde(default = "plain_text")]
  pub content_type: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fetch {
  pub pool: String,
  pub path: String,
  pub status: Option<u16>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Caching {
  #[serde(rename = "in")]
  pub cache: String,
  pub seconds: Option<u32>,
  pub statuses: BTreeMap<String, u32>,
  pub ignore_server: bool,
  pub key: Option<OneOrMany>,
  pub without_query: Vec<String>,
  pub without_cookies: bool,
  pub without_headers: Vec<String>,
  pub stale_on_error_seconds: Option<u32>,
  pub stale_while_refresh_seconds: Option<u32>,
  pub parts_mb: Option<u32>,
  pub obey_clients: bool,
  pub tags_header: Option<String>,
  pub tell_clients: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cache {
  pub name: String,
  #[serde(default = "memory")]
  pub memory_mb: u32,
  #[serde(default = "largest")]
  pub largest_mb: u32,
  pub disk: Option<Disk>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disk {
  pub folder: String,
  pub mb: u32,
}

fn memory() -> u32 {
  256
}

fn largest() -> u32 {
  16
}

/// Rules with a name, to use in several places.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
  pub name: String,
  pub rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Table {
  pub name: String,
  pub by: String,
  #[serde(default = "text")]
  pub kind: String,
  #[serde(default)]
  pub ignore_case: bool,
  #[serde(default)]
  pub entries: BTreeMap<String, String>,
  #[serde(default)]
  pub patterns: Vec<TablePattern>,
  pub file: Option<String>,
  /// For places.
  pub value: Option<String>,
  #[serde(default)]
  pub default: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TablePattern {
  pub matches: String,
  pub value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Split {
  pub name: String,
  pub by: String,
  pub parts: Vec<Part>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
  pub value: String,
  pub percent: Option<f64>,
  /// Instead of percent: how much compared with the others.
  pub weight: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counter {
  pub name: String,
  pub by: String,
  pub seconds: u32,
  #[serde(default = "entries")]
  pub entries: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limiter {
  pub name: String,
  pub by: String,
  pub requests: Option<u32>,
  #[serde(default = "one")]
  pub seconds: u32,
  #[serde(default)]
  pub burst: u32,
  pub concurrent: Option<u32>,
  pub bytes_per_second: Option<u32>,
  #[serde(default = "too_many")]
  pub status: u16,
  #[serde(default)]
  pub dry_run: bool,
  #[serde(default = "entries")]
  pub entries: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plugin {
  pub name: String,
  pub file: Option<String>,
  pub service: Option<Service>,
  #[serde(default)]
  pub settings: toml::Table,
  #[serde(default)]
  pub facts: BTreeMap<String, String>,
  #[serde(default)]
  pub files: BTreeMap<String, String>,
  #[serde(default)]
  pub pools: Vec<String>,
  pub on_failure: Option<String>,
  pub wait_ms: Option<u32>,
  pub cpu_ms: Option<u32>,
  pub memory_mb: Option<u32>,
  pub instances: Option<u32>,
  pub requests_per_instance: Option<u32>,
  pub table_entries: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
  pub pool: String,
  pub path: String,
  pub steps: Vec<String>,
  #[serde(default)]
  pub body_bytes: u32,
}

fn realm() -> String {
  "this site".to_owned()
}
fn all() -> f64 {
  100.0
}
fn found() -> u16 {
  302
}
fn plain_text() -> String {
  "text/plain; charset=utf-8".to_owned()
}
fn text() -> String {
  "text".to_owned()
}
fn entries() -> u32 {
  100_000
}
fn one() -> u32 {
  1
}
fn too_many() -> u16 {
  429
}
