//! What one request to a model took, and who pays for it.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use limentin_ai::{Price, Tokens, estimate};
use limentin_config::{Field, Target};

use crate::Service;
use crate::budget::Place;
use crate::status::Numbers;

/// What the logs know about a request to a model. The end of the answer completes it.
#[derive(Default)]
pub struct Report(Mutex<Facts>);

#[derive(Default)]
struct Facts {
  model: Option<String>,
  target: Option<String>,
  provider: Option<String>,
  end: Option<(Tokens, u64)>,
  first_word: Option<Duration>,
}

impl Report {
  fn facts(&self) -> MutexGuard<'_, Facts> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner)
  }

  pub(crate) fn asked_for(&self, model: &str) {
    self.facts().model = Some(model.to_owned());
  }

  #[must_use]
  pub fn get(&self, field: &Field) -> Option<String> {
    let facts = self.facts();
    let tokens = facts.end.map(|(tokens, _)| tokens);
    match field {
      Field::AiModel => facts.model.clone(),
      Field::AiTarget => facts.target.clone(),
      Field::AiProvider => facts.provider.clone(),
      Field::AiInput => Some(tokens?.input.to_string()),
      Field::AiCached => Some(tokens?.cached.to_string()),
      Field::AiOutput => Some(tokens?.output.to_string()),
      Field::AiCost => {
        let millionths = facts.end?.1;
        let (whole, rest) = (millionths / 1_000_000, millionths % 1_000_000);
        Some(format!("{whole}.{rest:06}"))
      }
      Field::AiFirstWord => {
        let time = facts.first_word?.as_secs_f64() * 1000.0;
        Some(format!("{time:.3}"))
      }
      _ => None,
    }
  }
}

/// Counts along while a request is answered. Dropping it is the end of the request.
pub struct Account {
  pub service: Arc<Service>,
  pub report: Arc<Report>,
  pub places: Vec<Place>,
  pub started: Instant,
  /// What the request probably has, for when nobody says it.
  pub expected: u64,
  /// Whether the request makes a model work.
  pub counts: bool,
  pub tokens: Tokens,
  /// Bytes of text in the answer so far.
  pub words: usize,
  pub is_whole: bool,
  first_word: Option<Instant>,
  /// Who works on it now.
  at: Option<(Arc<Numbers>, Price)>,
}

impl Account {
  pub fn new(service: Arc<Service>, report: Arc<Report>, expected: u64, counts: bool) -> Self {
    Self {
      service,
      report,
      places: Vec::new(),
      started: Instant::now(),
      expected,
      counts,
      tokens: Tokens::default(),
      words: 0,
      is_whole: false,
      first_word: None,
      at: None,
    }
  }

  /// From here on, `target` works on the request. `name` is the model as the provider calls it.
  pub fn goes_to(&mut self, model: &str, target: &Target, name: &str) {
    let label = target.model.as_deref().unwrap_or("");
    let numbers = self
      .service
      .kept
      .numbers(model, &target.provider.name, label);
    let price = target.price.map_or_else(Price::default, |price| Price {
      input: price.input,
      cached_input: price.cached_input,
      output: price.output,
    });
    self.at = Some((numbers, price));
    (self.tokens, self.words) = (Tokens::default(), 0);
    let mut facts = self.report.facts();
    facts.target = Some(name.to_owned());
    facts.provider = Some(target.provider.name.to_string());
  }

  /// It couldn't do it, so nobody pays.
  pub fn came_back(&mut self) {
    if let Some((numbers, _)) = self.at.take() {
      crate::add(&numbers.failures, 1);
    }
  }

  pub fn first_word(&mut self) {
    if self.first_word.is_none() {
      let now = Instant::now();
      self.first_word = Some(now);
      self.report.facts().first_word = Some(now.saturating_duration_since(self.started));
    }
  }
}

impl Drop for Account {
  #[expect(clippy::cast_precision_loss, reason = "no answer has that many tokens")]
  fn drop(&mut self) {
    let mut cost = 0;
    let mut tokens = Tokens::default();
    if let Some((numbers, price)) = self.at.take() {
      crate::add(&numbers.answers, 1);
      if self.counts {
        tokens = self.tokens;
        if tokens.input == 0 {
          tokens.input = self.expected;
        }
        if !self.is_whole || tokens.output == 0 {
          // The provider would have said it at the end.
          tokens.output = tokens.output.max(estimate(self.words));
        }
        cost = price.of(tokens);
        crate::add(&numbers.input, tokens.input);
        crate::add(&numbers.cached, tokens.cached);
        crate::add(&numbers.output, tokens.output);
        crate::add(&numbers.cost, cost);
      }
      if let Some(first) = self.first_word {
        let waited = first.saturating_duration_since(self.started);
        numbers.first_word.add(waited.as_secs_f64());
        let wrote = first.elapsed().as_secs_f64();
        // One token has no speed, and a short text comes in one piece.
        if tokens.output > 1 && wrote > 0.001 {
          numbers.speed.add((tokens.output - 1) as f64 / wrote);
        }
      }
      self.report.facts().end = Some((tokens, cost));
    }
    let kept = &self.service.kept;
    for place in &self.places {
      kept.budgets.leave(place, tokens.all(), cost);
    }
    if !self.places.is_empty() && tokens.all() > 0 {
      kept.is_new.store(true, Ordering::Release);
    }
  }
}
