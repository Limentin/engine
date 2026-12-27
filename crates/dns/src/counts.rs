//! What was asked and answered since the start, and how it is shown.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use domain::base::iana::Rcode;
use limentin_config::Dns;
use serde::Serialize;

/// Where an answer came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum From {
  Zone,
  Cache,
  /// Too old, but no server had a newer one.
  Stale,
  Server,
  Rule,
  /// There was none, or the client may not have it.
  Nobody,
}

impl From {
  pub const ALL: [Self; 6] = [
    Self::Zone,
    Self::Cache,
    Self::Stale,
    Self::Server,
    Self::Rule,
    Self::Nobody,
  ];

  #[must_use]
  pub fn name(self) -> &'static str {
    match self {
      Self::Zone => "zone",
      Self::Cache => "cache",
      Self::Stale => "stale",
      Self::Server => "server",
      Self::Rule => "rule",
      Self::Nobody => "nobody",
    }
  }
}

/// Those that everybody sees, and one place for all others.
const CODES: [Rcode; 6] = [
  Rcode::NOERROR,
  Rcode::FORMERR,
  Rcode::SERVFAIL,
  Rcode::NXDOMAIN,
  Rcode::NOTIMP,
  Rcode::REFUSED,
];

#[derive(Default)]
pub struct Counts {
  from: [AtomicU64; From::ALL.len()],
  codes: [AtomicU64; CODES.len()],
  other_codes: AtomicU64,
  /// Answers that a network would have got too often.
  same: AtomicU64,
}

impl Counts {
  pub fn add(&self, from: From, code: Rcode) {
    let mut places = From::ALL.iter().zip(&self.from);
    if let Some((_, count)) = places.find(|(one, _)| **one == from) {
      count.fetch_add(1, Ordering::Relaxed);
    }
    let mut places = CODES.iter().zip(&self.codes);
    let place = places.find(|(one, _)| **one == code);
    let count = place.map_or(&self.other_codes, |(_, count)| count);
    count.fetch_add(1, Ordering::Relaxed);
  }

  pub fn add_same(&self) {
    self.same.fetch_add(1, Ordering::Relaxed);
  }

  pub fn status(&self, config: &Dns, entries: usize, bytes: usize) -> DnsStatus {
    let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
    let codes = CODES.iter().map(ToString::to_string);
    let codes = codes.zip(self.codes.iter().map(read));
    let other = ("other".to_owned(), read(&self.other_codes));
    DnsStatus {
      name: config.name.to_string(),
      zones: config.zones.clone(),
      questions: From::ALL
        .iter()
        .map(|from| from.name())
        .zip(self.from.iter().map(read))
        .collect(),
      answers: codes.chain([other]).collect(),
      same_refused: read(&self.same),
      cache_entries: entries,
      cache_bytes: bytes,
    }
  }
}

/// For people who look at the gateway.
#[derive(Clone, Debug, Serialize)]
pub struct DnsStatus {
  pub name: String,
  pub zones: Vec<String>,
  /// By where the answer came from.
  pub questions: BTreeMap<&'static str, u64>,
  /// By their code.
  pub answers: BTreeMap<String, u64>,
  /// How often a network wanted the same too often.
  pub same_refused: u64,
  pub cache_entries: usize,
  pub cache_bytes: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct SiteStatus {
  pub name: String,
  /// `up`, `down`, `off`, or `unknown` while nobody has said anything yet.
  pub state: &'static str,
  pub addresses: Vec<std::net::IpAddr>,
}
