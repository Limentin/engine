use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use limentin_base::Name;
use limentin_config::Config;

use crate::bots::{Bots, Visitor};
use crate::filter::{Check, Filter, Verdict};
use crate::seen::Seen;

pub type Part<T> = limentin_base::Part<T, Counts>;

/// What a filter or a list of bots did so far.
#[derive(Default)]
pub struct Counts {
  pub clean: AtomicU64,
  pub found: AtomicU64,
  pub refused: AtomicU64,
  pub unread: AtomicU64,
  /// Requests that waited too long for their turn.
  pub late: AtomicU64,
  pub known: AtomicU64,
  pub seen: Seen,
}

impl Counts {
  pub fn add(count: &AtomicU64) {
    count.fetch_add(1, Ordering::Relaxed);
  }

  /// Takes note of what became of a request.
  pub fn note(&self, check: &Check, path: &str, client: std::net::IpAddr) {
    Self::add(match check.verdict() {
      Verdict::Clean => &self.clean,
      Verdict::Found => &self.found,
      Verdict::Refused => &self.refused,
      Verdict::Unread => &self.unread,
    });
    if !check.findings.is_empty() {
      self.seen.add(&check.findings, path, client);
    }
  }

  pub fn note_visitor(&self, visitor: &Visitor) {
    Self::add(match visitor {
      Visitor::Known(_) => &self.known,
      Visitor::Pretends(_) => &self.refused,
      Visitor::Passed => &self.clean,
      Visitor::Unproven => &self.found,
    });
  }
}

/// Everything of a config that keeps attacks and bots out.
pub struct Waf {
  pub filters: HashMap<Name, Part<Filter>>,
  pub bots: HashMap<Name, Part<Bots>>,
  /// For the riddles of `bots`. They stay good when the config changes.
  key: [u8; 32],
}

impl Waf {
  /// Reads files, and takes a moment for each filter that is new. `shared` is the key of gateways
  /// that work together, so that a riddle solved for one is solved for all.
  ///
  /// # Errors
  /// When a file or a rule can't be used.
  pub fn load(
    config: &Config,
    before: Option<&Self>,
    shared: Option<[u8; 32]>,
  ) -> Result<Self, String> {
    let mut key = [0; 32];
    match (shared, before) {
      (Some(shared), _) => key = shared,
      (None, Some(before)) => key = before.key,
      (None, None) => getrandom::fill(&mut key).map_err(|error| error.to_string())?,
    }
    let bots_before = before.filter(|before| before.key == key);
    let mut all = Self {
      filters: HashMap::new(),
      bots: HashMap::new(),
      key,
    };
    for one in &config.filters {
      let known = before.and_then(|before| before.filters.get(&one.name));
      let folder = one
        .attacks
        .iter()
        .filter_map(|attacks| attacks.folder.as_ref());
      let api = one.api.iter().map(|api| &api.file);
      let files: Vec<&PathBuf> = folder.chain(api).chain(&one.own_rules).collect();
      let is_same = |filter: &Filter| filter.config() == one;
      let part = Part::load(known, is_same, files, |_| Filter::load(one))?;
      all.filters.insert(one.name.clone(), part);
    }
    for one in &config.bots {
      let known = bots_before.and_then(|before| before.bots.get(&one.name));
      let files = one.known.iter().flat_map(|bot| &bot.files);
      let part = Part::load(
        known,
        |bots: &Bots| bots.is_of(one),
        files,
        |_| Bots::load(one, key).map_err(|error| format!("bots {}: {error}", one.name)),
      )?;
      all.bots.insert(one.name.clone(), part);
    }
    Ok(all)
  }

  #[must_use]
  pub fn have_new_files(&self) -> bool {
    self.filters.values().any(Part::has_new_files) || self.bots.values().any(Part::has_new_files)
  }
}
