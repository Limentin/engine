use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::Serialize;

use crate::Refusal;

/// Pairs of a client and a destination to remember. All others are counted together.
const MOST_FLOWS: usize = 10_000;
/// In place of the names in that sum.
const OTHERS: &str = "others";

/// What went through a forward proxy since the start, and what didn't.
#[derive(Default)]
pub struct Traffic(Mutex<Inner>);

#[derive(Default)]
struct Inner {
  flows: HashMap<(String, String), Sums>,
  /// By the entry of the config that allowed it. There are only as many as in the config.
  listed: BTreeMap<String, Sums>,
  refused: BTreeMap<Refusal, u64>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Sums {
  connections: u64,
  received: u64,
  sent: u64,
}

impl Sums {
  fn add(&mut self, received: u64, sent: u64) {
    self.connections += 1;
    self.received = self.received.saturating_add(received);
    self.sent = self.sent.saturating_add(sent);
  }
}

/// What one client had to do with one destination.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct Flow {
  /// Its user, or its address.
  pub client: String,
  pub destination: String,
  pub connections: u64,
  /// Bytes that the client sent.
  pub received: u64,
  pub sent: u64,
}

/// The same for an entry of the config, such as `*.example.com`.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct DestinationNumbers {
  pub listed_as: String,
  pub connections: u64,
  pub received: u64,
  pub sent: u64,
}

impl Traffic {
  fn lock(&self) -> MutexGuard<'_, Inner> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// Something that was allowed and is over now.
  pub fn passed(&self, client: &str, destination: &str, listed_as: &str, bytes: (u64, u64)) {
    let (received, sent) = bytes;
    let mut inner = self.lock();
    let mut key = (client.to_owned(), destination.to_owned());
    if inner.flows.len() >= MOST_FLOWS && !inner.flows.contains_key(&key) {
      key = (OTHERS.to_owned(), OTHERS.to_owned());
    }
    inner.flows.entry(key).or_default().add(received, sent);
    let listed = inner.listed.entry(listed_as.to_owned()).or_default();
    listed.add(received, sent);
  }

  pub fn refused(&self, why: Refusal) {
    *self.lock().refused.entry(why).or_default() += 1;
  }

  /// Those with the most bytes first.
  #[must_use]
  pub fn flows(&self, most: usize) -> Vec<Flow> {
    let inner = self.lock();
    let of = |((client, destination), sums): (&(String, String), &Sums)| Flow {
      client: client.clone(),
      destination: destination.clone(),
      connections: sums.connections,
      received: sums.received,
      sent: sums.sent,
    };
    let mut all: Vec<Flow> = inner.flows.iter().map(of).collect();
    drop(inner);
    let bytes = |flow: &Flow| flow.received.saturating_add(flow.sent);
    all.sort_unstable_by(|one, other| {
      let names = |flow: &Flow| (flow.client.clone(), flow.destination.clone());
      let order = bytes(other).cmp(&bytes(one));
      order.then_with(|| names(one).cmp(&names(other)))
    });
    all.truncate(most);
    all
  }

  #[must_use]
  pub fn destinations(&self) -> Vec<DestinationNumbers> {
    let inner = self.lock();
    let of = |(listed_as, sums): (&String, &Sums)| DestinationNumbers {
      listed_as: listed_as.clone(),
      connections: sums.connections,
      received: sums.received,
      sent: sums.sent,
    };
    inner.listed.iter().map(of).collect()
  }

  /// By reason, also those that never happened.
  #[must_use]
  pub fn refusals(&self) -> Vec<(&'static str, u64)> {
    let inner = self.lock();
    let of = |why: Refusal| (why.name(), inner.refused.get(&why).copied().unwrap_or(0));
    Refusal::ALL.map(of).to_vec()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn adds_up_by_client_destination_and_entry() {
    let traffic = Traffic::default();
    traffic.passed("ann", "a.test", "*.test", (1, 10));
    traffic.passed("ann", "a.test", "*.test", (2, 20));
    traffic.passed("bob", "b.test", "*.test", (3, 300));
    traffic.refused(Refusal::Private);
    let flows = traffic.flows(9);
    let first = flows.first().expect("one");
    assert_eq!((first.client.as_str(), first.sent), ("bob", 300));
    assert_eq!(flows.get(1).map(|one| one.connections), Some(2));
    assert_eq!(traffic.flows(1).len(), 1);
    let all = traffic.destinations();
    assert_eq!(
      all.first().map(|one| (one.received, one.sent)),
      Some((6, 330))
    );
    assert!(traffic.refusals().contains(&("private-address", 1)));
    assert!(traffic.refusals().contains(&("timeout", 0)));
  }

  #[test]
  fn many_destinations_take_only_so_much_memory() {
    let traffic = Traffic::default();
    for number in 0..MOST_FLOWS + 50 {
      traffic.passed("ann", &number.to_string(), "*", (1, 1));
    }
    assert_eq!(traffic.lock().flows.len(), MOST_FLOWS + 1);
    let first = traffic.flows(1).into_iter().next().expect("one");
    assert_eq!((first.client.as_str(), first.connections), (OTHERS, 50));
  }
}
