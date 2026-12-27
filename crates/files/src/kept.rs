//! What was found a moment ago. Each thread remembers it for itself, so nobody waits for a lock.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use limentin_config::Files as Config;
use limentin_workers::Each;

use crate::page::{Page, is_memory_full, open_files};
use crate::system;

/// How long we don't look again. A new version of a file is seen after this time at the latest.
pub const FRESH: Duration = Duration::from_secs(1);
/// How many paths a thread remembers in a folder, of those with a file and of the others.
const MOST_PATHS: usize = 1024;
/// Longer paths are looked up each time.
const LONGEST_PATH: usize = 1024;
/// How many larger files stay open. Clients need most of what the system allows.
static MOST_OPEN: LazyLock<usize> = LazyLock::new(|| (system::most_open() / 4).min(8192));
/// When everything is full, we look this rarely for what can go.
const TIDY_AGAIN: Duration = Duration::from_millis(100);

/// What is at a path.
#[derive(Clone, Debug)]
pub enum Look {
  File(Arc<Page>),
  /// There is nothing that may be seen.
  Nothing,
}

/// When something was found at a path, and what.
type Paths<T> = HashMap<Box<str>, (Instant, T)>;

#[derive(Debug)]
struct Shelf<T> {
  /// For each route its own ones, because each has its own options. There are few.
  routes: Vec<(Arc<Config>, Paths<T>)>,
  tidied: Option<Instant>,
}

impl<T> Default for Shelf<T> {
  fn default() -> Self {
    Self {
      routes: Vec::new(),
      tidied: None,
    }
  }
}

impl<T: Clone> Shelf<T> {
  fn get(&self, config: &Arc<Config>, path: &str) -> Option<T> {
    let mut routes = self.routes.iter();
    let (_, paths) = routes.find(|(one, _)| Arc::ptr_eq(one, config))?;
    let (since, what) = paths.get(path)?;
    (since.elapsed() < FRESH).then(|| what.clone())
  }

  fn tidy(&mut self) {
    self.tidied = Some(Instant::now());
    for (_, paths) in &mut self.routes {
      paths.retain(|_, (since, _)| since.elapsed() < FRESH);
    }
    self.routes.retain(|(_, paths)| !paths.is_empty());
  }

  fn has_room(&mut self, is_full: impl Fn() -> bool) -> bool {
    let is_full = |shelf: &Self| {
      let paths = shelf.routes.iter().map(|(_, paths)| paths.len());
      paths.sum::<usize>() >= MOST_PATHS || is_full()
    };
    if !is_full(self) {
      return true;
    }
    if self.tidied.is_some_and(|at| at.elapsed() < TIDY_AGAIN) {
      return false;
    }
    self.tidy();
    !is_full(self)
  }

  fn put(&mut self, config: &Arc<Config>, path: &str, what: T) {
    let new = (Instant::now(), what);
    let mut routes = self.routes.iter_mut();
    if let Some((_, paths)) = routes.find(|(one, _)| Arc::ptr_eq(one, config)) {
      paths.insert(path.into(), new);
    } else {
      let paths = HashMap::from([(path.into(), new)]);
      self.routes.push((Arc::clone(config), paths));
    }
  }
}

fn lock<T>(shelf: &Mutex<T>) -> MutexGuard<'_, T> {
  shelf.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Default)]
pub struct Kept {
  files: Each<Mutex<Shelf<Arc<Page>>>>,
  /// Apart, so that somebody who asks for thousands of wrong paths doesn't push the files out.
  nothing: Each<Mutex<Shelf<()>>>,
}

impl Kept {
  pub fn get(&self, config: &Arc<Config>, path: &str) -> Option<Look> {
    let page = lock(self.files.mine()).get(config, path);
    if let Some(page) = page {
      return Some(Look::File(page));
    }
    let nothing = lock(self.nothing.mine()).get(config, path);
    nothing.map(|()| Look::Nothing)
  }

  pub fn put(&self, config: &Arc<Config>, path: &str, look: &Look) {
    if path.len() > LONGEST_PATH {
      return;
    }
    match look {
      Look::File(page) => {
        let mut shelf = lock(self.files.mine());
        if shelf.has_room(|| open_files() > *MOST_OPEN || is_memory_full()) {
          shelf.put(config, path, Arc::clone(page));
        }
      }
      Look::Nothing => {
        let mut shelf = lock(self.nothing.mine());
        if shelf.has_room(|| false) {
          shelf.put(config, path, ());
        }
      }
    }
  }

  /// Closes what nobody has asked for lately. Otherwise a file that was deleted would keep its place
  /// on the disk.
  pub fn tidy(&self) {
    self.files.all().for_each(|shelf| lock(shelf).tidy());
    self.nothing.all().for_each(|shelf| lock(shelf).tidy());
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn config() -> Arc<Config> {
    Arc::new(Config {
      folder: "/".into(),
      index: Vec::new(),
      endings: Vec::new(),
      fallback: None,
      otherwise: None,
      packed: Vec::new(),
      listing: false,
      hidden: false,
      charset: None,
      types: [].into(),
    })
  }

  #[test]
  fn there_is_a_limit_and_old_ones_make_room() {
    let config = config();
    let mut shelf = Shelf::default();
    for number in 0..MOST_PATHS {
      assert!(shelf.has_room(|| false));
      shelf.put(&config, &number.to_string(), number);
    }
    assert!(!shelf.has_room(|| false));
    assert_eq!(shelf.get(&config, "7"), Some(7));
    let long_ago = Instant::now().checked_sub(FRESH * 2).expect("a time");
    for (_, paths) in &mut shelf.routes {
      paths.get_mut("7").expect("an entry").0 = long_ago;
    }
    assert_eq!(shelf.get(&config, "7"), None);
    shelf.tidied = Some(long_ago);
    assert!(shelf.has_room(|| false));
    assert!(!shelf.has_room(|| true));
  }

  #[test]
  fn each_route_has_its_own_ones() {
    let (one, other) = (config(), config());
    let mut shelf = Shelf::default();
    shelf.put(&one, "/a", 1);
    shelf.put(&other, "/a", 2);
    assert_eq!(shelf.get(&one, "/a"), Some(1));
    assert_eq!(shelf.get(&other, "/a"), Some(2));
    assert_eq!(shelf.get(&one, "/b"), None);
  }
}
