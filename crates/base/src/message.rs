use std::io::Write;
use std::str::FromStr;
use std::sync::{Arc, PoisonError, RwLock};

/// How much a message matters, with the names that NGINX has for them.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Level {
  Debug,
  Info,
  Notice,
  Warning,
  Error,
  Critical,
  Alert,
  Emergency,
}

const NAMES: [(&str, Level); 8] = [
  ("debug", Level::Debug),
  ("info", Level::Info),
  ("notice", Level::Notice),
  ("warn", Level::Warning),
  ("error", Level::Error),
  ("crit", Level::Critical),
  ("alert", Level::Alert),
  ("emerg", Level::Emergency),
];

/// Where the messages of the whole program go once a config says so.
pub trait Listener: Send + Sync {
  fn hear(&self, level: Level, line: &str);
}

static LISTENER: RwLock<Option<Arc<dyn Listener>>> = RwLock::new(None);

impl Level {
  /// Writes one line about the work of the gateway. A line that nobody can read is dropped: it must
  /// never stop the gateway. Text that came from the network belongs in here with `{:?}`, which
  /// escapes it.
  pub fn log(self, line: &str) {
    let listener = LISTENER.read().unwrap_or_else(PoisonError::into_inner);
    // Not under the lock: what listens may take a while.
    let listener = listener.clone();
    match listener {
      Some(listener) => listener.hear(self, line),
      None => log_at_once(line),
    }
  }

  #[must_use]
  pub fn name(self) -> &'static str {
    let mut names = NAMES.iter();
    let found = names.find(|(_, level)| *level == self);
    found.map(|(name, _)| *name).unwrap_or_default()
  }

  /// The number that syslog has for it: the less, the worse.
  #[must_use]
  pub fn severity(self) -> u8 {
    match self {
      Self::Emergency => 0,
      Self::Alert => 1,
      Self::Critical => 2,
      Self::Error => 3,
      Self::Warning => 4,
      Self::Notice => 5,
      Self::Info => 6,
      Self::Debug => 7,
    }
  }
}

impl FromStr for Level {
  type Err = ();

  fn from_str(text: &str) -> Result<Self, ()> {
    let mut names = NAMES.iter();
    let found = names.find(|(name, _)| *name == text);
    found.map(|(_, level)| *level).ok_or(())
  }
}

/// Writes an ordinary message, with the level `notice`.
pub fn log(line: &str) {
  Level::Notice.log(line);
}

/// Writes to the error output, past everything that a config says. For messages about the logs
/// themselves, and for when there is no config.
pub fn log_at_once(line: &str) {
  // One write for the whole line, so that lines of several threads don't mix.
  let _ = std::io::stderr().write_all(format!("{line}\n").as_bytes());
}

/// From now on, `listener` gets all messages.
pub fn listen_to_messages(listener: Arc<dyn Listener>) {
  *LISTENER.write().unwrap_or_else(PoisonError::into_inner) = Some(listener);
}

/// Messages go to the error output again, unless somebody else listens by now.
pub fn stop_listening(listener: &Arc<dyn Listener>) {
  let mut now = LISTENER.write().unwrap_or_else(PoisonError::into_inner);
  if now.as_ref().is_some_and(|now| Arc::ptr_eq(now, listener)) {
    *now = None;
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Mutex;

  use super::*;

  #[derive(Default)]
  struct Heard(Mutex<Vec<(Level, String)>>);

  impl Listener for Heard {
    fn hear(&self, level: Level, line: &str) {
      let mut all = self.0.lock().expect("a list");
      all.push((level, line.to_owned()));
    }
  }

  #[test]
  fn levels_have_names_and_an_order() {
    for (name, level) in NAMES {
      assert_eq!((name.parse(), level.name()), (Ok(level), name));
    }
    assert!("warning".parse::<Level>().is_err());
    assert!(NAMES.is_sorted_by_key(|(_, level)| *level));
    assert!(NAMES.is_sorted_by(|(_, one), (_, other)| one.severity() > other.severity()));
  }

  #[test]
  fn only_the_last_one_listens() {
    let (first, second) = (Arc::<Heard>::default(), Arc::<Heard>::default());
    let as_listener = |heard: &Arc<Heard>| Arc::clone(heard) as Arc<dyn Listener>;
    let (one, two) = (as_listener(&first), as_listener(&second));
    listen_to_messages(Arc::clone(&one));
    Level::Error.log("a");
    listen_to_messages(Arc::clone(&two));
    stop_listening(&one);
    log("b");
    stop_listening(&two);
    log("c");
    let all = |heard: &Heard| heard.0.lock().expect("a list").clone();
    assert_eq!(all(&first), [(Level::Error, "a".to_owned())]);
    assert_eq!(all(&second), [(Level::Notice, "b".to_owned())]);
  }
}
