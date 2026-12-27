use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use aws_lc_rs::digest::{SHA256, digest};
use bytes::Bytes;
use limentin_base::{Level, Name};
use limentin_config::{Plugin as Config, PluginFile, PluginKind, Template};
use tokio::sync::Semaphore;

use crate::copy::{Copy, Makes};
use crate::host::shorten;
use crate::table::Table;
use crate::{service, signature};

/// Counters of one plugin. A name for each request would fill the memory.
const MOST_COUNTERS: usize = 200;
/// Copies that wait for a request. More of them go when they are done.
const MOST_IDLE: usize = 128;
/// Lines of one plugin in the log, for each second.
const MOST_LINES: u64 = 50;

type Stamp = (SystemTime, u64);

/// All plugins of a config, ready to run.
#[derive(Default)]
pub struct Plugins {
  plugins: HashMap<Name, Arc<Plugin>>,
  /// The files that they were made of.
  files: Vec<(PathBuf, Option<Stamp>)>,
}

pub struct Plugin {
  pub config: Config,
  pub(crate) shared: Arc<Shared>,
  pub(crate) kind: Kind,
}

pub(crate) enum Kind {
  File(Box<Copies>),
  Service(service::Service),
}

/// Makes copies of a plugin, and keeps those that are free.
pub(crate) struct Copies {
  pub makes: Makes,
  pub file: PluginFile,
  /// What it was made of.
  digest: Vec<u8>,
  pub places: Arc<Semaphore>,
  idle: Mutex<Vec<Copy>>,
}

/// What all copies of one version of a plugin have in common.
pub struct Shared {
  pub name: Name,
  pub files: HashMap<String, Bytes>,
  pools: Vec<Name>,
  pub table_entries: usize,
  pub lasting: Arc<Lasting>,
}

/// What outlives a version.
#[derive(Default)]
pub struct Lasting {
  pub table: Table,
  counters: Mutex<BTreeMap<String, u64>>,
  pub steps: AtomicU64,
  pub failures: AtomicU64,
  pub microseconds: AtomicU64,
  pub calls: AtomicU64,
  /// A second, and the lines in it.
  lines: Mutex<(u64, u64)>,
}

/// For the metrics.
pub struct Numbers {
  pub steps: u64,
  pub failures: u64,
  pub seconds: f64,
  pub calls: u64,
  pub copies: usize,
  pub table_entries: usize,
  /// Those that the plugin counts itself.
  pub counters: BTreeMap<String, u64>,
}

impl Lasting {
  pub fn count(&self, name: &str, more: u64) {
    let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(number) = counters.get_mut(name) {
      *number = number.saturating_add(more);
    } else if counters.len() < MOST_COUNTERS && name.len() <= 200 {
      counters.insert(name.to_owned(), more);
    }
  }

  fn may_write(&self, second: u64) -> bool {
    let mut lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
    let (last, count) = &mut *lines;
    if *last != second {
      (*last, *count) = (second, 0);
    }
    *count += 1;
    *count <= MOST_LINES
  }
}

impl Shared {
  pub fn say(&self, level: Level, text: &str) {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    if self
      .lasting
      .may_write(since.map_or(0, |since| since.as_secs()))
    {
      // One line stays one line, whatever a client made the plugin write.
      let text = shorten(text).replace(|letter: char| letter.is_control(), " ");
      level.log(&format!("plugin {}: {text}", self.name));
    }
  }

  pub fn pool(&self, name: &str) -> Result<&Name, String> {
    let mut pools = self.pools.iter();
    let pool = pools.find(|pool| pool.as_str() == name);
    pool.ok_or_else(|| format!("the config doesn't let this plugin use pool {name:?}"))
  }
}

impl Copies {
  /// One that is free.
  pub fn take(&self) -> Option<Copy> {
    let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
    idle.pop()
  }

  pub fn give_back(&self, copy: Copy) {
    if copy.requests >= self.file.requests_per_instance {
      return;
    }
    let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
    if idle.len() < MOST_IDLE {
      idle.push(copy);
    }
  }
}

impl Plugin {
  #[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
  pub fn numbers(&self) -> Numbers {
    let lasting = &self.shared.lasting;
    let read = |number: &AtomicU64| number.load(Ordering::Relaxed);
    let counters = lasting
      .counters
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
      .clone();
    Numbers {
      steps: read(&lasting.steps),
      failures: read(&lasting.failures),
      seconds: read(&lasting.microseconds) as f64 / 1e6,
      calls: read(&lasting.calls),
      copies: match &self.kind {
        Kind::File(copies) => copies
          .file
          .instances
          .saturating_sub(copies.places.available_permits()),
        Kind::Service(_) => 0,
      },
      table_entries: lasting.table.len(),
      counters,
    }
  }

  pub fn name(&self) -> &Name {
    &self.config.name
  }

  /// What the plugin may know about each request.
  pub fn facts(&self) -> &[(String, Template)] {
    &self.config.facts
  }
}

impl Plugins {
  /// Reads and compiles what changed since `before`, and tries it. This takes a while, so it isn't
  /// for a thread of the runtime.
  ///
  /// # Errors
  /// Says which plugin can't be used, and why.
  pub fn load(configs: &[Config], before: Option<&Self>) -> Result<Self, String> {
    let mut plugins = Self::default();
    for config in configs {
      let known = before.and_then(|before| before.plugins.get(&config.name));
      let plugin = plugins.load_one(config, known);
      let plugin = plugin.map_err(|error| format!("plugin {}: {error}", config.name))?;
      plugins.plugins.insert(config.name.clone(), plugin);
    }
    Ok(plugins)
  }

  fn load_one(
    &mut self,
    config: &Config,
    known: Option<&Arc<Plugin>>,
  ) -> Result<Arc<Plugin>, String> {
    let lasting = known.map(|known| Arc::clone(&known.shared.lasting));
    let mut shared = Shared {
      name: config.name.clone(),
      files: HashMap::new(),
      pools: Vec::new(),
      table_entries: 0,
      lasting: lasting.unwrap_or_default(),
    };
    let file = match &config.kind {
      PluginKind::File(file) => file,
      PluginKind::Service(service) => {
        return Ok(Arc::new(Plugin {
          kind: Kind::Service(service::Service::new(service)),
          config: config.clone(),
          shared: Arc::new(shared),
        }));
      }
    };
    let content = self.read(&file.file)?;
    if !file.signers.is_empty() {
      for signer in &file.signers {
        self.note(signer);
      }
      self.note(&signature::beside(&file.file));
      signature::check(&file.file, &content, &file.signers)?;
    }
    for (name, path) in &file.files {
      shared.files.insert(name.clone(), self.read(path)?.into());
    }
    shared.pools.clone_from(&file.pools);
    shared.table_entries = file.table_entries;
    let digest = digest(&SHA256, &content).as_ref().to_vec();
    let known = known.and_then(|known| match &known.kind {
      Kind::File(copies) if copies.digest == digest => Some((known, copies)),
      _ => None,
    });
    if let Some((known, _)) = known
      && known.config == *config
      && known.shared.files == shared.files
    {
      return Ok(Arc::clone(known));
    }
    let shared = Arc::new(shared);
    let component = known.map(|(_, copies)| copies.makes.component.clone());
    let makes = Makes::new(component, &content, config, file, Arc::clone(&shared))?;
    let copies = Copies {
      digest,
      places: Arc::new(Semaphore::new(file.instances.min(Semaphore::MAX_PERMITS))),
      idle: Mutex::default(),
      file: file.clone(),
      makes,
    };
    Ok(Arc::new(Plugin {
      kind: Kind::File(Box::new(copies)),
      config: config.clone(),
      shared,
    }))
  }

  /// Makes a first copy of each plugin, so that one that can't start is no surprise later.
  ///
  /// # Errors
  /// Says which plugin can't start, and why.
  pub async fn try_all(&self) -> Result<(), String> {
    for (name, plugin) in &self.plugins {
      if let Kind::File(copies) = &plugin.kind
        && copies.idle.lock().is_ok_and(|idle| idle.is_empty())
        && copies.places.available_permits() == copies.file.instances.min(Semaphore::MAX_PERMITS)
      {
        let copy = copies.makes.copy().await;
        let copy = copy.map_err(|error| format!("plugin {name}: {error}"))?;
        copies.give_back(copy);
      }
    }
    Ok(())
  }

  fn note(&mut self, file: &Path) {
    self.files.push((file.to_owned(), stamp(file)));
  }

  fn read(&mut self, file: &Path) -> Result<Vec<u8>, String> {
    // Before reading: what changes in between is noticed later.
    self.note(file);
    std::fs::read(file).map_err(|error| format!("{}: {error}", file.display()))
  }

  pub fn have_new_files(&self) -> bool {
    let mut files = self.files.iter();
    files.any(|(file, before)| stamp(file) != *before)
  }

  pub fn get(&self, name: &Name) -> Option<&Arc<Plugin>> {
    self.plugins.get(name)
  }
}

fn stamp(file: &Path) -> Option<Stamp> {
  let about = std::fs::metadata(file).ok()?;
  Some((about.modified().ok()?, about.len()))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn counters_and_lines_have_a_limit() {
    let lasting = Lasting::default();
    for number in 0..MOST_COUNTERS + 5 {
      lasting.count(&format!("n{number}"), 1);
    }
    lasting.count("n0", 2);
    let counters = lasting.counters.lock().expect("a lock");
    assert_eq!(counters.len(), MOST_COUNTERS);
    assert_eq!(counters.get("n0"), Some(&3));
    let written = (0..MOST_LINES + 9).filter(|_| lasting.may_write(7)).count();
    assert_eq!(written as u64, MOST_LINES);
    assert!(lasting.may_write(8));
  }
}
