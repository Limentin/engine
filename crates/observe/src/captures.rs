use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use limentin_expression::{Condition, Facts, Found};
use serde_json::Value;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::Span;

/// Spans that may wait for the next message to the collector.
const WAITING_SPANS: usize = 10_000;

/// Finished steps of traces, until the next message to the collector.
#[derive(Default)]
pub struct Spans {
  waiting: Mutex<Vec<Span>>,
  lost: AtomicUsize,
}

impl Spans {
  pub fn add(&self, span: Span) {
    let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
    if waiting.len() < WAITING_SPANS {
      waiting.push(span);
    } else {
      self.lost.fetch_add(1, Ordering::Relaxed);
    }
  }

  #[must_use]
  pub fn take(&self) -> Vec<Span> {
    std::mem::take(&mut *self.waiting.lock().unwrap_or_else(PoisonError::into_inner))
  }

  #[must_use]
  pub fn lost(&self) -> usize {
    self.lost.load(Ordering::Relaxed)
  }

  /// They didn't reach the collector.
  pub fn lose(&self, count: usize) {
    self.lost.fetch_add(count, Ordering::Relaxed);
  }
}

/// People who look at some requests as they come.
#[derive(Default)]
pub struct Captures {
  /// How many there are, so that nobody has to look when there is none.
  count: AtomicUsize,
  all: Mutex<Vec<Capture>>,
}

struct Capture {
  when: Option<Condition>,
  bodies: bool,
  left: usize,
  sender: UnboundedSender<String>,
}

impl Captures {
  /// Each message is one request in JSON. The channel ends after `count` of them, and dropping it
  /// ends the capture.
  #[must_use]
  pub fn start(
    &self,
    when: Option<Condition>,
    count: usize,
    bodies: bool,
  ) -> UnboundedReceiver<String> {
    let (sender, receiver) = unbounded_channel();
    let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
    all.push(Capture {
      when,
      bodies,
      left: count,
      sender,
    });
    self.count.store(all.len(), Ordering::Relaxed);
    receiver
  }

  #[must_use]
  pub fn is_empty(&self) -> bool {
    self.count.load(Ordering::Relaxed) == 0
  }

  /// Shows it to those who want to see it. `picture` learns whether they want bodies.
  pub fn show(&self, facts: &impl Facts, picture: impl Fn(bool) -> Value) {
    let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
    for capture in &mut *all {
      let when = capture.when.as_ref();
      if capture.left > 0 && when.is_none_or(|when| when.holds(facts, &mut Found::default())) {
        capture.left -= 1;
        let _ = capture.sender.send(picture(capture.bodies).to_string());
      }
    }
    all.retain(|capture| capture.left > 0 && !capture.sender.is_closed());
    self.count.store(all.len(), Ordering::Relaxed);
  }
}
