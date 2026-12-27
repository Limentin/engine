//! What is known about own model servers: how busy they say they are, and what they have read.

use limentin_base::Place;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use limentin_ai::{Blocks, Busy, Load, Prefixes, score};
use serde::Serialize;

/// Blocks of requests that are remembered for one provider. Each stands for half a kilobyte.
const MOST_BLOCKS: usize = 200_000;
/// What a server said longer ago is worth nothing.
const OLD: Duration = Duration::from_secs(10);

pub struct Stations {
  loads: Mutex<HashMap<Place, Told>>,
  prefixes: Mutex<Prefixes<Place>>,
}

#[derive(Clone, Copy)]
struct Told {
  load: Load,
  /// Our own requests that were running there. They are in what it said.
  active: usize,
  at: Instant,
}

/// How a model server is doing.
#[derive(Debug, Serialize)]
pub struct StationStatus {
  pub address: String,
  pub waiting: f64,
  pub running: f64,
  /// From 0 to 1.
  pub memory: f64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Default for Stations {
  fn default() -> Self {
    Self {
      loads: Mutex::default(),
      prefixes: Mutex::new(Prefixes::new(MOST_BLOCKS)),
    }
  }
}

impl Stations {
  pub fn blocks<'a>(&self, parts: impl IntoIterator<Item = &'a str>) -> Blocks {
    lock(&self.prefixes).blocks(parts)
  }

  pub fn learn(&self, blocks: &Blocks, server: Place) {
    lock(&self.prefixes).learn(blocks, server);
  }

  /// `active` are our own requests there now.
  pub fn score(&self, blocks: &Blocks, server: Place, active: usize, now: Instant) -> f64 {
    let told = lock(&self.loads).get(&server).copied();
    let told = told.filter(|told| now.saturating_duration_since(told.at) < OLD);
    let sent_since = active.saturating_sub(told.map_or(0, |told| told.active));
    score(&Busy {
      load: told.map(|told| told.load).unwrap_or_default(),
      sent_since: u32::try_from(sent_since).unwrap_or(u32::MAX),
      cached: lock(&self.prefixes).cached(blocks, server),
    })
  }

  /// What all servers say now. Those that say nothing are left out.
  pub fn told(&self, all: impl IntoIterator<Item = (Place, usize, Load)>, at: Instant) {
    let all = all.into_iter();
    let all = all.map(|(server, active, load)| (server, Told { load, active, at }));
    *lock(&self.loads) = all.collect();
  }

  /// Of those that said something lately.
  pub fn status(&self) -> Vec<StationStatus> {
    let loads = lock(&self.loads);
    let mut all: Vec<StationStatus> = loads
      .iter()
      .filter(|(_, told)| told.at.elapsed() < OLD)
      .map(|(address, told)| StationStatus {
        address: address.to_string(),
        waiting: told.load.waiting,
        running: told.load.running,
        memory: told.load.memory,
      })
      .collect();
    all.sort_by(|a, b| a.address.cmp(&b.address));
    all
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn requests_since_the_last_word_count_too() {
    let stations = Stations::default();
    let server = |last| Place::Ip(([10, 0, 0, last], 1).into());
    let (one, two) = (server(1), server(2));
    let now = Instant::now();
    let load = |waiting| Load {
      waiting,
      ..Load::default()
    };
    stations.told([(one, 5, load(0.0)), (two, 0, load(3.0))], now);
    let nothing = stations.blocks([]);
    let better = |active_one, active_two, now| {
      stations.score(&nothing, one, active_one, now)
        < stations.score(&nothing, two, active_two, now)
    };
    assert!(better(5, 0, now));
    assert!(!better(9, 0, now));
    // Nobody knows what is true now, so only our own requests count.
    assert!(!better(5, 0, now + OLD));
    assert!(better(0, 5, now + OLD));
  }
}
