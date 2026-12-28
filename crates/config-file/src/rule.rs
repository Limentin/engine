//! The parts of the file that rules are made of.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Deserialize;

use crate::access::{Cors, Csrf, SecurityHeaders, SignedLink, UseSignIn};
use crate::filter::UseFilter;
use crate::{OneOrMany, TextOr};

/// Something that happens to a request, an answer or a connection. Without `when`, it always does.
#[derive(Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Rule {
  /// The condition, such as `path starts_with '/api/' and method == 'POST'`.
  pub when: Option<String>,
  /// Names of `limiters` that count this request.
  pub limit: Option<OneOrMany>,
  /// Asks for a name and a password.
  pub password: Option<Password>,
  /// Says which other websites may read the answers in a browser.
  pub cors: Option<Cors>,
  /// Refuses forms and WebSockets of other websites.
  pub csrf: Option<Csrf>,
  /// The name of `tokens`. Lets nobody in without a valid one.
  pub token: Option<String>,
  /// The name of a `sign_ins`. Sends people to their identity provider.
  pub sign_in: Option<TextOr<UseSignIn>>,
  /// The name of `api_keys`. Lets nobody in without a valid key.
  pub api_key: Option<String>,
  /// Only lets signed addresses in, as `limentin sign` makes them.
  pub signed_link: Option<SignedLink>,
  /// The name of a `credentials`, which the server gets.
  pub credentials: Option<String>,
  /// Adds the headers that every page should have. `{}` is enough.
  pub security_headers: Option<SecurityHeaders>,
  /// The name of a `bots`. Keeps programs out.
  pub bots: Option<String>,
  /// The name of a `filters` that looks for attacks, or `off`.
  pub filter: Option<TextOr<UseFilter>>,
  /// Asks a service of yours whether the request may go on.
  pub ask: Option<Ask>,
  /// Names of `counters` that count this.
  pub count: Option<OneOrMany>,
  /// Changes headers of the request.
  pub headers: Headers,
  /// Another path for the server, such as `/product?id=${1}`.
  pub rewrite: Option<String>,
  /// Another pool.
  pub pool: Option<String>,
  /// Names of `plugins` that see the request.
  pub plugin: Option<OneOrMany>,
  /// The name of a `caches` that keeps the answers.
  pub cache: Option<TextOr<Caching>>,
  /// The name of a pool that gets a copy. Nobody waits for its answer.
  pub copy_to: Option<TextOr<Copy>>,
  /// Breaks something on purpose, for tests.
  pub fault: Option<Fault>,
  /// Changes headers of the answer.
  pub answer_headers: Headers,
  /// Repairs the `Location` of a server that doesn't know its public address.
  pub fix_redirects: bool,
  /// Repairs the cookies of a server that doesn't know its public address.
  pub cookies: Option<Cookies>,
  /// Sends the client to another address.
  pub redirect: Option<TextOr<Redirect>>,
  /// Answers by itself.
  pub answer: Option<Answer>,
  /// Takes the answer from a pool, such as an error page.
  pub fetch: Option<Fetch>,
  /// Goes on with another route: its name, or a path. After an answer, that route answers instead.
  pub go_to: Option<String>,
  /// Hangs up without an answer.
  pub refuse: bool,
  /// How long servers may take.
  pub timeouts: Option<Timeouts>,
  /// Skips the rules after this one.
  pub last: bool,
}

/// Changes to headers, in this order.
#[derive(Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Headers {
  /// Names to take away.
  pub remove: Vec<String>,
  /// Headers that then have only this value.
  pub set: BTreeMap<String, String>,
  /// Headers that are added to those that are there.
  pub add: BTreeMap<String, String>,
}

/// How long servers may take.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
  /// All tries together, until the answer begins.
  pub answer_ms: Option<u32>,
  /// One server, until its answer begins.
  pub try_ms: Option<u32>,
}

/// Asks for a name and a password.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Password {
  /// A file as `htpasswd -B` writes it.
  pub file: String,
  /// What the browser says that it is for.
  #[serde(default = "realm")]
  pub realm: String,
}

/// Asks a service of yours whether a request may go on. A status from 200 to 299 is a yes.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Ask {
  /// The pool with the service.
  pub pool: String,
  /// The path to ask for.
  pub path: String,
  /// Headers of its answer that the server gets.
  #[serde(default)]
  pub copy_headers: Vec<String>,
}

/// Sends a copy of requests to another pool.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Copy {
  /// The pool.
  pub pool: String,
  /// The share of the requests.
  #[serde(default = "all")]
  pub percent: f64,
}

/// Breaks something on purpose, for tests.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Fault {
  /// The share of the requests.
  #[serde(default = "all")]
  pub percent: f64,
  /// Waits so long.
  #[serde(default)]
  pub delay_ms: u32,
  /// Answers with this status.
  pub status: Option<u16>,
}

/// Changes to the cookies of a server.
#[derive(Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Cookies {
  /// The domain.
  pub domain: Option<String>,
  /// The path.
  pub path: Option<String>,
  /// Only over TLS.
  pub secure: bool,
  /// Scripts can't read them.
  pub http_only: bool,
  /// Whether other websites can send them along.
  #[schemars(extend("enum" = ["Strict", "Lax", "None"]))]
  pub same_site: Option<String>,
}

/// Sends the client to another address.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Redirect {
  /// The address or the path.
  pub to: String,
  /// 301, 302, 303, 307 or 308.
  #[serde(default = "found")]
  pub status: u16,
}

/// An answer of the gateway itself.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Answer {
  /// The status. Without it, it is 200, or the one that the answer has already.
  pub status: Option<u16>,
  /// The text.
  pub text: Option<String>,
  /// Instead of `text`: a file.
  pub file: Option<String>,
  /// What it is.
  #[serde(default = "plain_text")]
  pub content_type: String,
}

/// Takes the answer from a pool, such as an error page.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Fetch {
  /// The pool.
  pub pool: String,
  /// The path to ask for.
  pub path: String,
  /// The status that the client gets.
  pub status: Option<u16>,
}

/// Keeps answers.
#[derive(Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Caching {
  /// The name of a `caches`.
  #[serde(rename = "in")]
  pub cache: String,
  /// How long, when the server doesn't say it.
  pub seconds: Option<u32>,
  /// The same for other statuses, such as `{ 404 = 10, 500-599 = 1 }`.
  pub statuses: BTreeMap<String, u32>,
  /// These times count more than what the server says.
  pub ignore_server: bool,
  /// Keeps one answer for each of these, such as `${cookie.language}`.
  pub key: Option<OneOrMany>,
  /// Parts of the query that change nothing, such as `utm_*`. The server never gets them.
  pub without_query: Vec<String>,
  /// Takes the cookies away from the request.
  pub without_cookies: bool,
  /// Takes these headers away from the request.
  pub without_headers: Vec<String>,
  /// Old answers for so long when the server fails.
  pub stale_on_error_seconds: Option<u32>,
  /// Old answers for so long while a new one comes.
  pub stale_while_refresh_seconds: Option<u32>,
  /// Keeps long answers in parts of this size, and only those that somebody wanted.
  pub parts_mb: Option<u32>,
  /// A client can ask for a new answer.
  pub obey_clients: bool,
  /// The header in which the server names tags, for purges.
  pub tags_header: Option<String>,
  /// Says in the header `Cache-Status` where the answer came from.
  pub tell_clients: bool,
}

/// Room for answers that are kept.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Cache {
  /// Its name, for rules.
  pub name: String,
  /// How much memory it takes.
  #[serde(default = "memory")]
  pub memory_mb: u32,
  /// Longer answers aren't kept. Without it: 16, or less if `memory_mb` is.
  pub largest_mb: Option<u32>,
  /// Also keeps answers on disk.
  pub disk: Option<Disk>,
}

/// The part of a cache on disk. It is still there after a restart.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Disk {
  /// The folder, for this cache alone.
  pub folder: String,
  /// How much room it takes.
  pub mb: u32,
  /// How many answers it keeps. Then the one goes that nobody has asked for the longest. The list of
  /// them is in memory, with about 0.7 KB for each. One with a long address or long tags counts as
  /// several.
  #[serde(default = "answers")]
  pub answers: u32,
}

fn answers() -> u32 {
  500_000
}

fn memory() -> u32 {
  256
}

/// Rules with a name, to use in several places.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Policy {
  /// The name.
  pub name: String,
  /// The rules.
  pub rules: Vec<Rule>,
}

/// Answers one text with another.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Table {
  /// Its name, for rules.
  pub name: String,
  /// What to look up, such as `${path}`.
  pub by: String,
  /// What the entries are: texts, networks, ranges such as `100-199`, or places from a MaxMind
  /// file.
  #[serde(default = "text")]
  #[schemars(extend("enum" = ["text", "network", "range", "place"]))]
  pub kind: String,
  /// Takes `A` and `a` for the same.
  #[serde(default)]
  pub ignore_case: bool,
  /// The entries.
  #[serde(default)]
  pub entries: BTreeMap<String, String>,
  /// Regular expressions, for what isn't in `entries`.
  #[serde(default)]
  pub patterns: Vec<TablePattern>,
  /// A file with more entries, or the MaxMind file.
  pub file: Option<String>,
  /// For places: which value of the file, such as `country.iso_code`.
  pub value: Option<String>,
  /// The answer for everything else.
  #[serde(default)]
  pub default: String,
}

/// A regular expression of a table.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TablePattern {
  /// The expression.
  pub matches: String,
  /// The answer. `${1}` is what the first pair of brackets found.
  pub value: String,
}

/// Shares visitors out. The same one always gets the same part.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Split {
  /// Its name, for rules.
  pub name: String,
  /// What tells visitors apart, such as `${visitor}`.
  pub by: String,
  /// The parts.
  pub parts: Vec<Part>,
}

/// One part of a split.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Part {
  /// What rules see.
  pub value: String,
  /// Its share.
  pub percent: Option<f64>,
  /// Instead of percent: how much compared with the others.
  pub weight: Option<u32>,
}

/// Counts events for each client.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Counter {
  /// Its name, for rules.
  pub name: String,
  /// What is counted apart, such as `${client}`. With IPv6, all addresses of a `/64` are one client.
  pub by: String,
  /// The time that is looked at.
  pub seconds: u32,
  /// The most clients that are remembered.
  #[serde(default = "entries")]
  pub entries: u32,
}

/// How much each client may ask for.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Limiter {
  /// Its name, for the rule `limit`.
  pub name: String,
  /// Who is counted apart, such as `${client}` or `${user}`. With IPv6, all addresses of a `/64`
  /// are one client.
  pub by: String,
  /// So many requests in `seconds`.
  pub requests: Option<u32>,
  /// The time for `requests`.
  #[serde(default = "one")]
  pub seconds: u32,
  /// So many more at once after a break.
  #[serde(default)]
  pub burst: u32,
  /// The most requests at the same time.
  pub concurrent: Option<u32>,
  /// How fast answers go out.
  pub bytes_per_second: Option<u32>,
  /// What the others get.
  #[serde(default = "too_many")]
  pub status: u16,
  /// Only writes down whom it would refuse.
  #[serde(default)]
  pub dry_run: bool,
  /// The most clients that are remembered.
  #[serde(default = "entries")]
  pub entries: u32,
}

/// Code of your own.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Plugin {
  /// Its name, for rules.
  pub name: String,
  /// The WebAssembly file.
  pub file: Option<String>,
  /// Instead of `file`: a service of yours, which gets requests as JSON.
  pub service: Option<Service>,
  /// Whatever the plugin wants to know.
  #[serde(default)]
  #[schemars(with = "serde_json::Map<String, serde_json::Value>")]
  pub settings: toml::Table,
  /// What it is told besides the request, such as `{ client = "${client}" }`.
  #[serde(default)]
  pub facts: BTreeMap<String, String>,
  /// Files that it can read, by the name that it knows them by.
  #[serde(default)]
  pub files: BTreeMap<String, String>,
  /// Pools that it can ask.
  #[serde(default)]
  pub pools: Vec<String>,
  /// What happens to the request when it fails.
  #[schemars(extend("enum" = ["pass", "refuse"]))]
  pub on_failure: Option<String>,
  /// The longest that one step can take, with all that it waits for.
  pub wait_ms: Option<u32>,
  /// The longest that one step can compute.
  pub cpu_ms: Option<u32>,
  /// The memory of each copy.
  pub memory_mb: Option<u32>,
  /// The most copies at the same time.
  pub instances: Option<u32>,
  /// A new copy takes over after so many requests.
  pub requests_per_instance: Option<u32>,
  /// The most entries in the table that its copies share.
  pub table_entries: Option<u32>,
}

/// A service that works like a plugin.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Service {
  /// The pool with the service.
  pub pool: String,
  /// The path to ask for.
  pub path: String,
  /// When it is asked: `request`, `answer` or both.
  pub steps: Vec<String>,
  /// How much of the body it gets.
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
