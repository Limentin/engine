//! AI models: who answers for which one, how much of them somebody may use, and which tools of MCP
//! servers may be called.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

use http::HeaderName;
use limentin_base::Name;
use limentin_expression::{Condition, Moment, Template};

use crate::Pool;
use crate::access::{Period, early};
use crate::check::{Result, check_name, count, seconds, wrong};
use crate::check_rule::{Names, header, known, share};
use crate::check_stream::{check_http_pool, check_no_hash_text};
use crate::file_ai as file;
use crate::rule::Share;

/// Chooses a server of the pool for each request: an endpoint picker of the Gateway API Inference
/// Extension.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Picker {
  /// Where it is.
  pub pool: Name,
  /// Whether the gateway chooses itself when the picker can't.
  pub is_open: bool,
  pub timeout: Duration,
  /// It has to see all of a request.
  pub largest_request: usize,
}

/// Models that clients can ask for on some routes.
#[derive(Clone, Debug)]
pub struct Ai {
  pub name: Name,
  /// The first that fits counts.
  pub models: Vec<Model>,
  pub budgets: Vec<Budget>,
  /// Where it stands how much of the budgets is used up, so that a restart doesn't forget it.
  pub usage_file: Option<PathBuf>,
  pub largest_request: usize,
  /// How long a provider has until it says something, before another one gets the request.
  pub first_word: Duration,
  /// The same for an answer that comes as a whole.
  pub whole_answer: Duration,
  /// Whether captures show what was asked and answered.
  pub capture_prompts: bool,
}

#[derive(Clone, Debug)]
pub struct Model {
  pub names: Vec<Pattern>,
  pub when: Option<Condition>,
  /// Their shares are 100 percent together.
  pub to: Vec<Target>,
  /// One after the other, when none of `to` can answer.
  pub otherwise: Vec<Target>,
}

/// A name of a model, or how it starts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Pattern {
  Exact(String),
  Start(String),
}

impl Pattern {
  #[must_use]
  pub fn fits(&self, name: &str) -> bool {
    match self {
      Self::Exact(own) => own == name,
      Self::Start(start) => name.starts_with(start),
    }
  }
}

/// A model of a provider.
#[derive(Clone, Debug)]
pub struct Target {
  pub provider: Provider,
  /// What the provider calls it. Without it, what the client asked for.
  pub model: Option<String>,
  pub share: Share,
  pub price: Option<Price>,
}

/// For a million tokens, in whatever currency.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Price {
  pub input: f64,
  /// For what the provider still had in its cache.
  pub cached_input: f64,
  pub output: f64,
}

/// Somebody with models: a company, or a pool of own servers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Provider {
  pub name: Name,
  pub pool: Name,
  pub speaks_anthropic: bool,
  /// Clients never see what is in it.
  pub key_file: Option<PathBuf>,
  /// In front of `/chat/completions` and the others. Empty or with a slash in front.
  pub base_path: String,
  /// Where each server says how busy it is. Then the least busy one gets the next request.
  pub load_path: Option<String>,
  /// Of the client, which the provider gets besides the usual ones.
  pub pass_headers: Vec<HeaderName>,
}

/// How much somebody may use in each period, which starts at midnight, the full hour and so on, in
/// UTC.
#[derive(Clone, Debug)]
pub struct Budget {
  pub name: Name,
  pub by: Template,
  pub when: Option<Condition>,
  pub most: Most,
  pub per: Period,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Most {
  Tokens(u64),
  /// In millionths of the currency of the prices.
  Cost(u64),
}

/// Servers with tools for AI programs, which speak the Model Context Protocol.
#[derive(Clone, Debug)]
pub struct Mcp {
  pub name: Name,
  pub pool: Name,
  /// The first that fits counts. Without any, everybody may use every tool.
  pub tools: Vec<McpTools>,
  pub largest_message: usize,
}

/// Tools that somebody may use. A `*` stands for any text.
#[derive(Clone, Debug)]
pub struct McpTools {
  pub when: Option<Condition>,
  pub allow: Vec<String>,
  pub deny: Vec<String>,
}

fn condition(names: &Names, place: &str, text: Option<&String>) -> Result<Option<Condition>> {
  let Some(text) = text else { return Ok(None) };
  let when = Condition::parse(text).or_else(|error| wrong(format!("{place}: when: {error}")))?;
  names.fields(place, when.fields())?;
  if names.moment(when.fields()) != Moment::Request {
    return wrong(format!(
      "{place}: when: {text:?} must be known when the request comes"
    ));
  }
  Ok(Some(when))
}

fn check_provider(one: file::Provider, names: &Names) -> Result<Provider> {
  let name = check_name("ai provider", &one.name)?;
  let what = format!("ai provider {name}");
  let is_path = |text: &str| {
    let path = text.parse::<http::uri::PathAndQuery>();
    path.is_ok_and(|path| path.as_str() == text) && text.starts_with('/')
  };
  let base_path = one.base_path.trim_end_matches('/').to_owned();
  if !base_path.is_empty() && !is_path(&base_path) || base_path.contains('?') {
    return wrong(format!(
      "{what}: base_path is a path such as /v1, not {:?}",
      one.base_path
    ));
  }
  if let Some(path) = one.load_path.as_ref().filter(|path| !is_path(path)) {
    return wrong(format!(
      "{what}: load_path is a path such as /metrics, not {path:?}"
    ));
  }
  let mut pass_headers = Vec::new();
  for name in &one.pass_headers {
    let name = header(&what, name)?;
    if matches!(name.as_str(), "authorization" | "x-api-key" | "cookie") {
      return wrong(format!(
        "{what}: {name} belongs to the client, and no provider ever gets it"
      ));
    }
    pass_headers.push(name);
  }
  Ok(Provider {
    pool: known(&what, "pool", &one.pool, &names.pools)?,
    speaks_anthropic: match one.speaks.as_str() {
      "openai" => false,
      "anthropic" => true,
      other => {
        return wrong(format!(
          "{what}: speaks is openai or anthropic, not {other:?}"
        ));
      }
    },
    key_file: one.key_file.map(PathBuf::from),
    base_path,
    load_path: one.load_path,
    pass_headers,
    name,
  })
}

pub fn check_providers(all: Vec<file::Provider>, names: &Names) -> Result<Vec<Provider>> {
  let mut checked: Vec<Provider> = Vec::new();
  for one in all {
    let one = check_provider(one, names)?;
    if checked.iter().any(|other| other.name == one.name) {
      return wrong(format!("two ai providers are named {}", one.name));
    }
    checked.push(one);
  }
  Ok(checked)
}

pub fn check_ai(all: Vec<file::Ai>, providers: &[Provider], names: &Names) -> Result<Vec<Ai>> {
  let mut checked: Vec<Ai> = Vec::new();
  for one in all {
    let name = check_name("ai", &one.name)?;
    let what = format!("ai {name}");
    if checked.iter().any(|other| other.name == name) {
      return wrong(format!("two of ai are named {name}"));
    }
    if one.models.is_empty() {
      return wrong(format!("{what}: it needs a model"));
    }
    let models = one.models.into_iter();
    let models = models.map(|model| check_model(&what, model, providers, names));
    let models: Vec<Model> = models.collect::<Result<_>>()?;
    check_order(&what, &models)?;
    let mut budgets: Vec<Budget> = Vec::new();
    for budget in one.budgets {
      let budget = check_budget(&what, budget, names)?;
      if budgets.iter().any(|other| other.name == budget.name) {
        return wrong(format!("{what}: two budgets are named {}", budget.name));
      }
      let has_price = |target: &Target| target.price.is_some();
      let mut targets = models
        .iter()
        .flat_map(|model| model.to.iter().chain(&model.otherwise));
      if matches!(budget.most, Most::Cost(_)) && !targets.any(has_price) {
        return wrong(format!(
          "{what}: budget {}: no model has a price, so nothing ever costs anything",
          budget.name
        ));
      }
      budgets.push(budget);
    }
    let limit = |name: &str| format!("{what}: {name}");
    checked.push(Ai {
      models,
      budgets,
      usage_file: one.usage_file.map(PathBuf::from),
      largest_request: count(&limit("largest_request_bytes"), one.largest_request_bytes)?,
      first_word: seconds(&limit("first_word_seconds"), one.first_word_seconds)?,
      whole_answer: seconds(&limit("answer_seconds"), one.answer_seconds)?,
      capture_prompts: one.capture_prompts,
      name,
    });
  }
  let files: Vec<_> = checked
    .iter()
    .filter_map(|one| one.usage_file.as_ref())
    .collect();
  if files.iter().collect::<HashSet<_>>().len() < files.len() {
    return wrong("ai: each one needs a usage_file of its own".to_owned());
  }
  Ok(checked)
}

/// Whether every model can be reached.
fn check_order(what: &str, models: &[Model]) -> Result<()> {
  let mut taken: Vec<&Pattern> = Vec::new();
  for model in models {
    for name in &model.names {
      let (Pattern::Exact(text) | Pattern::Start(text)) = name;
      let hides = |other: &&Pattern| match (*other, name) {
        (Pattern::Exact(_), Pattern::Start(_)) => false,
        (other, _) => other.fits(text),
      };
      if taken.iter().any(hides) {
        return wrong(format!(
          "{what}: nobody gets to the model {text:?}, because one before it has this name and no \
           condition"
        ));
      }
    }
    if model.when.is_none() {
      taken.extend(&model.names);
    }
  }
  Ok(())
}

fn check_model(
  what: &str,
  model: file::Model,
  providers: &[Provider],
  names: &Names,
) -> Result<Model> {
  let place = format!("{what}: model {:?}", model.name);
  let pattern = |text: &String| {
    let (start, has_star) = match text.strip_suffix('*') {
      Some(start) => (start, true),
      None => (text.as_str(), false),
    };
    if start.contains('*') || text.is_empty() {
      return wrong(format!("{place}: a name can only have a * at its end"));
    }
    Ok(match has_star {
      true => Pattern::Start(start.to_owned()),
      false => Pattern::Exact(text.clone()),
    })
  };
  let all = std::iter::once(&model.name).chain(&model.aliases);
  let patterns = all.map(pattern).collect::<Result<Vec<_>>>()?;
  if model.to.is_empty() {
    return wrong(format!("{place}: to needs a provider"));
  }
  let has_shares = model.to.iter().any(|target| target.share.is_some());
  let mut to = Vec::new();
  let mut sum = 0;
  let parts = u32::try_from(model.to.len()).unwrap_or(u32::MAX);
  for target in model.to {
    let part = match (target.share, has_shares) {
      (None, false) => Share(Share::ALL.0.div_ceil(parts)),
      (None, true) => {
        return wrong(format!(
          "{place}: every one in to has a share, or none has one"
        ));
      }
      // It gets nothing by itself, but is there when another one fails.
      (Some(0.0), _) => Share(0),
      (Some(percent), _) => share(&place, percent)?,
    };
    sum += part.0;
    to.push(check_target(&place, target, part, providers)?);
  }
  if has_shares && sum != Share::ALL.0 {
    return wrong(format!("{place}: the shares must be 100 percent together"));
  }
  let mut otherwise = Vec::new();
  for target in model.otherwise {
    if target.share.is_some() {
      return wrong(format!(
        "{place}: otherwise is asked one after the other, without a share"
      ));
    }
    otherwise.push(check_target(&place, target, Share(0), providers)?);
  }
  Ok(Model {
    names: patterns,
    when: condition(names, &place, model.when.as_ref())?,
    to,
    otherwise,
  })
}

fn check_target(
  place: &str,
  target: file::Target,
  share: Share,
  providers: &[Provider],
) -> Result<Target> {
  let name = check_name("ai provider", &target.provider)?;
  let mut providers = providers.iter();
  let provider = providers.find(|provider| provider.name == name);
  let price = match target.price {
    None => None,
    Some(price) => {
      let cached_input = price.cached_input.unwrap_or(price.input);
      let all = [price.input, cached_input, price.output];
      if !all.iter().all(|one| (0.0..1_000_000.0).contains(one)) {
        return wrong(format!("{place}: a price is a number from 0"));
      }
      Some(Price {
        input: price.input,
        cached_input,
        output: price.output,
      })
    }
  };
  Ok(Target {
    provider: match provider {
      Some(provider) => provider.clone(),
      None => return wrong(format!("{place}: there is no ai provider named {name}")),
    },
    model: target.model,
    share,
    price,
  })
}

fn check_budget(what: &str, budget: file::Budget, names: &Names) -> Result<Budget> {
  let name = check_name("budget", &budget.name)?;
  let place = format!("{what}: budget {name}");
  let most = match (budget.tokens, budget.cost) {
    (Some(tokens), None) if tokens > 0 => Most::Tokens(tokens),
    (None, Some(cost)) if (0.000_001..1e12).contains(&cost) =>
    {
      #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "it is above 0 and far below the largest number"
      )]
      Most::Cost((cost * 1_000_000.0).round() as u64)
    }
    _ => return wrong(format!("{place}: it needs tokens or cost, above 0")),
  };
  let Some(by) = early(names, &format!("{place}: by"), Some(&budget.by))? else {
    return wrong(format!("{place}: by is missing"));
  };
  Ok(Budget {
    by,
    when: condition(names, &place, budget.when.as_ref())?,
    most,
    per: Period::parse(&place, &budget.per)?,
    name,
  })
}

pub fn check_mcp(all: Vec<file::Mcp>, names: &Names) -> Result<Vec<Mcp>> {
  let mut checked: Vec<Mcp> = Vec::new();
  for one in all {
    let name = check_name("mcp", &one.name)?;
    let what = format!("mcp {name}");
    if checked.iter().any(|other| other.name == name) {
      return wrong(format!("two of mcp are named {name}"));
    }
    let mut tools: Vec<McpTools> = Vec::new();
    for (number, group) in one.tools.into_iter().enumerate() {
      let place = format!("{what}: tools {}", number + 1);
      if tools.last().is_some_and(|last| last.when.is_none()) {
        return wrong(format!(
          "{place}: the one before it has no condition, so nobody gets here"
        ));
      }
      tools.push(McpTools {
        when: condition(names, &place, group.when.as_ref())?,
        allow: group.allow,
        deny: group.deny,
      });
    }
    checked.push(Mcp {
      pool: known(&what, "pool", &one.pool, &names.pools)?,
      tools,
      largest_message: count(
        &format!("{what}: largest_message_bytes"),
        one.largest_message_bytes,
      )?,
      name,
    });
  }
  Ok(checked)
}

pub fn check_picker(what: &str, picker: &file::Picker) -> Result<Picker> {
  let what = format!("{what}: picker");
  let largest = format!("{what}: largest_request_bytes");
  Ok(Picker {
    pool: check_name("pool", &picker.pool)?,
    is_open: picker.open,
    timeout: seconds(&format!("{what}: timeout_seconds"), picker.timeout_seconds)?,
    largest_request: count(&largest, picker.largest_request_bytes)?,
  })
}

/// Whether the pools of the pickers are there and can be asked.
pub fn check_pickers(pools: &[Pool]) -> Result<()> {
  for pool in pools {
    let Some(picker) = &pool.picker else {
      continue;
    };
    let what = format!("pool {}: picker", pool.name);
    let Some(asked) = pools.iter().find(|one| one.name == picker.pool) else {
      return wrong(format!("{what}: there is no pool {}", picker.pool));
    };
    if asked.picker.is_some() {
      return wrong(format!("{what}: pool {} has a picker itself", asked.name));
    }
    if !asked.http2 {
      let name = &asked.name;
      return wrong(format!("{what}: pool {name} needs http2 = true, for gRPC"));
    }
    if pool.sticky.is_some() {
      return wrong(format!("{what}: it can't choose together with sticky"));
    }
    check_http_pool(&what, asked)?;
  }
  Ok(())
}

/// Whether the pools behind them can take requests.
pub fn check_ai_pools(providers: &[Provider], mcp: &[Mcp], pools: &[Pool]) -> Result<()> {
  let of_providers = providers
    .iter()
    .map(|one| (format!("ai provider {}", one.name), &one.pool));
  let of_mcp = mcp
    .iter()
    .map(|one| (format!("mcp {}", one.name), &one.pool));
  for (what, name) in of_providers.chain(of_mcp) {
    if let Some(pool) = pools.iter().find(|pool| pool.name == *name) {
      check_http_pool(&what, pool)?;
      check_no_hash_text(&what, pool)?;
      if pool.picker.is_some() {
        return wrong(format!(
          "{what}: pool {name} has a picker, which only works with pool in a route"
        ));
      }
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::Config;

  const GOOD: &str = r#"
    [[ai_providers]]
    name = "own"
    pool = "servers"
    load_path = "/metrics"
    [[ai_providers]]
    name = "outside"
    pool = "servers"
    speaks = "anthropic"
    key_file = "key"
    base_path = "/v1/"
    [[ai]]
    name = "models"
    usage_file = "usage"
    [[ai.models]]
    name = "chat"
    aliases = ["gpt-*"]
    to = [
      { provider = "own", model = "qwen", share = 90 },
      { provider = "outside", share = 10, price = { input = 3, output = 15 } },
    ]
    otherwise = [{ provider = "outside" }]
    [[ai.models]]
    name = "*"
    when = "header.x == \"y\""
    to = [{ provider = "own" }, { provider = "outside" }]
    [[ai.budgets]]
    name = "each"
    by = "${user}"
    cost = 2.5
    per = "day"
    [[mcp]]
    name = "tools"
    pool = "servers"
    tools = [{ when = "user == \"ann\"", allow = ["*"] }, { allow = ["get_*"] }]
    [[pools]]
    name = "servers"
    servers = ["127.0.0.1:8000"]
    [[virtual_servers]]
    name = "web"
    listen = "127.0.0.1:18474"
    routes = [{ path = "/v1", ai = "models" }, { path = "/mcp", mcp = "tools" }]
  "#;

  fn check(text: &str) -> std::result::Result<Config, String> {
    Config::parse(text).map_err(|error| error.to_string())
  }

  #[test]
  fn reads_models_and_tools() {
    let config = check(GOOD).expect("a good config");
    let ai = config.ai.first().expect("one");
    let chat = ai.models.first().expect("one");
    assert!(chat.names.iter().any(|name| name.fits("gpt-x")));
    let shares: Vec<u32> = chat.to.iter().map(|target| target.share.0).collect();
    assert_eq!(shares, [9000, 1000]);
    let price = chat.to.last().and_then(|target| target.price);
    assert_eq!(price.map(|price| price.cached_input), Some(3.0));
    assert_eq!(
      ai.budgets.first().map(|one| one.most),
      Some(Most::Cost(2_500_000))
    );
    let outside = chat.otherwise.first().expect("one");
    assert_eq!(outside.provider.base_path, "/v1");
    assert!(outside.provider.speaks_anthropic);
    assert_eq!(config.mcp.first().map(|one| one.tools.len()), Some(2));
  }

  #[test]
  fn refuses_what_can_not_work() {
    for (from, to, words) in [
      ("share = 90", "share = 80", "100 percent"),
      ("share = 90 }", "}", "every one in to"),
      (
        "provider = \"own\", model",
        "provider = \"x\", model",
        "no ai provider",
      ),
      ("\"gpt-*\"", "\"g*t\"", "at its end"),
      (
        "aliases = [\"gpt-*\"]",
        "aliases = [\"*\"]",
        "nobody gets to",
      ),
      (
        "speaks = \"anthropic\"",
        "speaks = \"latin\"",
        "openai or anthropic",
      ),
      ("cost = 2.5", "", "tokens or cost"),
      ("cost = 2.5", "tokens = 0", "tokens or cost"),
      (
        "price = { input = 3, output = 15 }",
        "",
        "nothing ever costs",
      ),
      ("${user}", "${status}", "when the request comes"),
      ("header.x ==", "status ==", "when the request comes"),
      ("per = \"day\"", "per = \"year\"", "month"),
      (
        "base_path = \"/v1/\"",
        "base_path = \"v1\"",
        "a path such as",
      ),
      (
        "load_path = \"/metrics\"",
        "pass_headers = [\"X-API-Key\"]",
        "belongs to the client",
      ),
      (
        "{ when = \"user == \\\"ann\\\"\", ",
        "{ ",
        "nobody gets here",
      ),
      ("ai = \"models\"", "ai = \"other\"", "no ai named other"),
      ("mcp = \"tools\"", "mcp = \"other\"", "no mcp named other"),
      (
        "mcp = \"tools\"",
        "mcp = \"tools\", ai = \"models\"",
        "only one of",
      ),
      (
        "servers = [\"127.0.0.1:8000\"]",
        "servers = [\"127.0.0.1:8000\"]\nsource = \"client\"",
        "ai provider own",
      ),
    ] {
      let config = GOOD.replace(from, to);
      assert_ne!(config, GOOD, "{from}");
      let error = check(&config).expect_err(words);
      assert!(error.contains(words), "{words}: {error}");
    }
  }

  #[test]
  fn a_picker_has_a_pool_that_speaks_grpc() {
    let with = |picker: &str, http2: bool| {
      Config::parse(&format!(
        r#"
        [[pools]]
        name = "models"
        servers = ["127.0.0.1:1"]
        picker = {picker}
        [[pools]]
        name = "picker"
        servers = ["127.0.0.1:2"]
        http2 = {http2}
        [[virtual_servers]]
        name = "a"
        listen = "127.0.0.1:3"
        routes = [{{ path = "/", pool = "models" }}]
        "#
      ))
    };
    let good = "{ pool = \"picker\", open = true }";
    let config = with(good, true).expect("a config");
    let picker = config.pools.first().and_then(|pool| pool.picker.as_ref());
    assert!(picker.is_some_and(|picker| picker.is_open && picker.timeout.as_secs() == 10));
    assert!(with(good, false).is_err());
    assert!(with("{ pool = \"nobody\" }", true).is_err());
    assert!(with("{ pool = \"models\" }", true).is_err());
  }
}
