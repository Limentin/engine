use std::sync::atomic::{AtomicU64, Ordering};

use rustls::CommonState;

use crate::is_post_quantum;

/// How connections agreed on their keys. It outlives the config.
#[derive(Debug, Default)]
pub struct Counts {
  all: AtomicU64,
  post_quantum: AtomicU64,
}

/// The numbers of [`Counts`] at one moment.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Handshakes {
  pub all: u64,
  pub post_quantum: u64,
}

impl Counts {
  /// Counts a connection whose handshake is done.
  pub fn add(&self, connection: &CommonState) {
    let group = connection.negotiated_key_exchange_group();
    self.add_one(group.is_some_and(|group| is_post_quantum(group.name())));
  }

  /// The same for a connection of QUIC.
  pub fn add_one(&self, post_quantum: bool) {
    self.all.fetch_add(1, Ordering::Relaxed);
    if post_quantum {
      self.post_quantum.fetch_add(1, Ordering::Relaxed);
    }
  }

  #[must_use]
  pub fn numbers(&self) -> Handshakes {
    Handshakes {
      all: self.all.load(Ordering::Relaxed),
      post_quantum: self.post_quantum.load(Ordering::Relaxed),
    }
  }
}
