//! How models and tools are doing, for the config API and the metrics.

use std::collections::BTreeMap;
use std::sync::PoisonError;
use std::sync::atomic::{AtomicU64, Ordering};

use limentin_observe::{Histogram, Page};
use serde::Serialize;

use crate::{Models, StationStatus};

/// In seconds.
const FIRST_WORD: [f64; 11] = [0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0];
/// In tokens for each second.
const SPEED: [f64; 9] = [1.0, 5.0, 10.0, 20.0, 40.0, 80.0, 160.0, 320.0, 640.0];

/// Of one model of a provider.
pub struct Numbers {
  pub answers: AtomicU64,
  pub failures: AtomicU64,
  pub input: AtomicU64,
  pub cached: AtomicU64,
  pub output: AtomicU64,
  /// In millionths.
  pub cost: AtomicU64,
  pub first_word: Histogram,
  pub speed: Histogram,
}

impl Default for Numbers {
  fn default() -> Self {
    Self {
      answers: AtomicU64::new(0),
      failures: AtomicU64::new(0),
      input: AtomicU64::new(0),
      cached: AtomicU64::new(0),
      output: AtomicU64::new(0),
      cost: AtomicU64::new(0),
      first_word: Histogram::new(&FIRST_WORD),
      speed: Histogram::new(&SPEED),
    }
  }
}

#[derive(Debug, Serialize)]
pub struct AiStatus {
  pub name: String,
  pub models: Vec<ProviderStatus>,
  /// Requests that were refused, by the budget that was used up.
  pub over_budget: BTreeMap<String, u64>,
  /// By provider: how busy its servers say they are.
  pub servers: BTreeMap<String, Vec<StationStatus>>,
}

#[derive(Debug, Serialize)]
pub struct ProviderStatus {
  /// As the config calls it.
  pub model: String,
  pub provider: String,
  /// As the provider calls it. Empty: as the client does.
  pub target: String,
  pub answers: u64,
  /// Times that it couldn't do it, and somebody else was asked.
  pub failures: u64,
  pub tokens_in: u64,
  pub tokens_cached: u64,
  pub tokens_out: u64,
  pub cost: f64,
}

#[derive(Debug, Serialize)]
pub struct McpStatus {
  pub name: String,
  pub messages: u64,
  /// Calls of tools that weren't allowed.
  pub refused_calls: u64,
}

impl Models {
  #[must_use]
  #[expect(clippy::cast_precision_loss, reason = "nobody spends that much")]
  pub fn status(&self) -> Vec<AiStatus> {
    let read = |number: &AtomicU64| number.load(Ordering::Relaxed);
    let one = |service: &std::sync::Arc<crate::Service>| {
      let kept = &service.kept;
      let numbers = kept.numbers.lock().unwrap_or_else(PoisonError::into_inner);
      let models = numbers
        .iter()
        .map(|([model, provider, target], one)| ProviderStatus {
          model: model.clone(),
          provider: provider.clone(),
          target: target.clone(),
          answers: read(&one.answers),
          failures: read(&one.failures),
          tokens_in: read(&one.input),
          tokens_cached: read(&one.cached),
          tokens_out: read(&one.output),
          cost: read(&one.cost) as f64 / 1e6,
        });
      let models = models.collect();
      let used = |name: &&limentin_base::Name| {
        let mut models = service.config.models.iter();
        models.any(|model| {
          let mut targets = model.to.iter().chain(&model.otherwise);
          targets.any(|target| target.provider.name == **name)
        })
      };
      let servers = self.stations.keys().filter(used);
      let servers = servers.filter_map(|name| {
        let stations = self.stations.get(name)?;
        Some((name.to_string(), stations.status()))
      });
      AiStatus {
        name: service.config.name.to_string(),
        models,
        over_budget: kept
          .over
          .lock()
          .unwrap_or_else(PoisonError::into_inner)
          .clone(),
        servers: servers.collect(),
      }
    };
    self.all.iter().map(one).collect()
  }

  #[must_use]
  pub fn status_of_tools(&self) -> Vec<McpStatus> {
    self.tools.iter().map(|one| one.status()).collect()
  }
}

/// Adds the models and the tools to the metrics.
#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
pub fn tell(page: &mut Page, models: &Models) {
  let status = models.status();
  type Value = fn(&ProviderStatus) -> f64;
  let numbers: [(&str, &str, Value); 6] = [
    (
      "answers_total",
      "Requests that a provider answered.",
      |one| one.answers as f64,
    ),
    (
      "failures_total",
      "Times that a provider couldn't answer.",
      |one| one.failures as f64,
    ),
    ("tokens_in_total", "Tokens that models read.", |one| {
      one.tokens_in as f64
    }),
    (
      "tokens_cached_total",
      "Those of them that were in a cache.",
      |one| one.tokens_cached as f64,
    ),
    ("tokens_out_total", "Tokens that models wrote.", |one| {
      one.tokens_out as f64
    }),
    (
      "cost_total",
      "What it cost, in the currency of the prices.",
      |one| one.cost,
    ),
  ];
  for (name, help, value) in numbers {
    let name = format!("ai_{name}");
    for ai in &status {
      for one in &ai.models {
        let labels = labels(&ai.name, [&one.model, &one.provider, &one.target]);
        page.add(&name, "counter", help, &labels, value(one));
      }
    }
  }
  type Values = fn(&Numbers) -> &Histogram;
  let histograms: [(&str, &str, Values); 2] = [
    (
      "ai_first_word_seconds",
      "Time until a stream says something.",
      |one| &one.first_word,
    ),
    (
      "ai_tokens_per_second",
      "How fast a stream is after its first word.",
      |one| &one.speed,
    ),
  ];
  for (name, help, values) in histograms {
    for service in &models.all {
      let kept = &service.kept;
      let numbers = kept.numbers.lock().unwrap_or_else(PoisonError::into_inner);
      for ([model, provider, target], one) in numbers.iter() {
        let labels = labels(service.config.name.as_str(), [model, provider, target]);
        page.histogram(name, help, &labels, values(one));
      }
    }
  }
  for ai in &status {
    for (budget, count) in &ai.over_budget {
      let labels = [("ai", ai.name.as_str()), ("budget", budget.as_str())];
      let help = "Requests that were refused because a budget is used up.";
      page.add(
        "ai_over_budget_total",
        "counter",
        help,
        &labels,
        *count as f64,
      );
    }
  }
  let tools = models.status_of_tools();
  for one in &tools {
    let labels = [("mcp", one.name.as_str())];
    let help = "Messages to servers with tools.";
    page.add(
      "mcp_messages_total",
      "counter",
      help,
      &labels,
      one.messages as f64,
    );
  }
  for one in &tools {
    let labels = [("mcp", one.name.as_str())];
    let help = "Calls of tools that weren't allowed.";
    let count = one.refused_calls as f64;
    page.add("mcp_refused_calls_total", "counter", help, &labels, count);
  }
}

fn labels<'a>(ai: &'a str, names: [&'a String; 3]) -> [(&'a str, &'a str); 4] {
  let [model, provider, target] = names.map(String::as_str);
  [
    ("ai", ai),
    ("model", model),
    ("provider", provider),
    ("target", target),
  ]
}
