//! The engine only warns about a rule that can never match. Nobody would notice, so it is an error.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, PoisonError};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber, subscriber};

/// Runs `make`, and returns the first warning instead of what it made.
pub fn without_warnings<T>(make: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
  let first = Arc::<Mutex<Option<String>>>::default();
  let made = subscriber::with_default(Listener(Arc::clone(&first)), make)?;
  let first = first.lock().unwrap_or_else(PoisonError::into_inner).take();
  first.map_or(Ok(made), Err)
}

struct Listener(Arc<Mutex<Option<String>>>);

impl Subscriber for Listener {
  fn enabled(&self, metadata: &Metadata<'_>) -> bool {
    *metadata.level() <= Level::WARN
  }

  fn new_span(&self, _: &Attributes<'_>) -> Id {
    Id::from_u64(1)
  }

  fn record(&self, _: &Id, _: &Record<'_>) {}

  fn record_follows_from(&self, _: &Id, _: &Id) {}

  fn event(&self, event: &Event<'_>) {
    let mut text = Text(String::new());
    event.record(&mut text);
    let mut first = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    first.get_or_insert(text.0);
  }

  fn enter(&self, _: &Id) {}

  fn exit(&self, _: &Id) {}
}

struct Text(String);

impl Visit for Text {
  fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
    let start = if self.0.is_empty() { "" } else { ", " };
    let _ = match field.name() {
      "message" => write!(self.0, "{start}{value:?}"),
      name => write!(self.0, "{start}{name} {value:?}"),
    };
  }
}
