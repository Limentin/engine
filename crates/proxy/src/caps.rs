//! How much one virtual server lets in.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use limentin_config::VirtualServer;

/// The counters of one virtual server. They stay when the config changes.
pub struct Counters {
  active: AtomicUsize,
  requests: AtomicU64,
  refused: AtomicU64,
  bucket: Mutex<Option<Bucket>>,
}

/// Requests that may still come right now, filled up all the time.
#[derive(Clone, Copy)]
struct Bucket {
  left: f64,
  at: Instant,
}

/// A request inside its virtual server. Dropping it makes room for another one.
pub struct Inside(Arc<Counters>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Full {
  TooMany,
  TooFast,
}

impl Counters {
  pub fn new() -> Self {
    Self {
      active: AtomicUsize::new(0),
      requests: AtomicU64::new(0),
      refused: AtomicU64::new(0),
      bucket: Mutex::new(None),
    }
  }

  pub fn enter(self: &Arc<Self>, server: &VirtualServer, now: Instant) -> Result<Inside, Full> {
    self.requests.fetch_add(1, Ordering::Relaxed);
    let entered = self
      .active
      .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
        server
          .concurrent_requests
          .is_none_or(|most| active < most)
          .then_some(active + 1)
      });
    let result = if entered.is_err() {
      Err(Full::TooMany)
    } else {
      let inside = Inside(Arc::clone(self));
      match server.requests_per_second {
        Some(rate) if !self.is_in_time(rate, now) => Err(Full::TooFast),
        _ => Ok(inside),
      }
    };
    if result.is_err() {
      self.refused.fetch_add(1, Ordering::Relaxed);
    }
    result
  }

  /// A second's worth may come at once.
  fn is_in_time(&self, rate: u32, now: Instant) -> bool {
    let rate = f64::from(rate);
    let mut bucket = self.bucket.lock().unwrap_or_else(PoisonError::into_inner);
    let left = match *bucket {
      Some(Bucket { left, at }) => {
        (left + now.saturating_duration_since(at).as_secs_f64() * rate).min(rate)
      }
      None => rate,
    };
    let allowed = left >= 1.0;
    *bucket = Some(Bucket {
      left: if allowed { left - 1.0 } else { left },
      at: now,
    });
    allowed
  }

  /// Requests in progress, all so far, and those refused.
  pub fn numbers(&self) -> (usize, u64, u64) {
    (
      self.active.load(Ordering::Relaxed),
      self.requests.load(Ordering::Relaxed),
      self.refused.load(Ordering::Relaxed),
    )
  }
}

impl Drop for Inside {
  fn drop(&mut self) {
    self.0.active.fetch_sub(1, Ordering::AcqRel);
  }
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use limentin_config::Config;

  use super::*;

  fn server(cap: &str) -> VirtualServer {
    let text = format!(
      r#"
      [[virtual_servers]]
      name = "v"
      listen = "127.0.0.1:80"
      routes = [{{ path = "/", pool = "p" }}]
      {cap}
      [[pools]]
      name = "p"
      servers = ["127.0.0.1:1"]
      "#
    );
    let mut config = Config::parse(&text).expect("a good config");
    config.virtual_servers.remove(0)
  }

  #[test]
  fn lets_in_as_many_as_allowed_at_the_same_time() {
    let server = server("concurrent_requests = 2");
    let counters = Arc::new(Counters::new());
    let now = Instant::now();
    let first = counters.enter(&server, now);
    let second = counters.enter(&server, now);
    assert!(first.is_ok() && second.is_ok());
    assert_eq!(counters.enter(&server, now).err(), Some(Full::TooMany));
    drop(first);
    assert!(counters.enter(&server, now).is_ok());
    drop(second);
    assert_eq!(counters.numbers(), (0, 4, 1));
  }

  #[test]
  fn lets_in_as_many_per_second_as_allowed() {
    let server = server("requests_per_second = 10");
    let counters = Arc::new(Counters::new());
    let start = Instant::now();
    let come = |count: u32, now: Instant| {
      (0..count)
        .filter(|_| counters.enter(&server, now).is_ok())
        .count()
    };
    assert_eq!(come(50, start), 10);
    assert_eq!(come(50, start + Duration::from_millis(500)), 5);
    // A long silence doesn't add up to more than a second's worth.
    assert_eq!(come(50, start + Duration::from_secs(60)), 10);
  }
}
