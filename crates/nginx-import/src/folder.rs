//! The files that a config names.

use std::path::{Component, Path, PathBuf};

/// Where files come from. Tests have theirs in memory.
pub trait Folder {
  /// # Errors
  /// When it isn't there, or is no text.
  fn read(&self, path: &Path) -> Result<String, String>;

  /// The names in a folder.
  fn list(&self, path: &Path) -> Vec<String>;

  fn is_file(&self, path: &Path) -> bool;

  /// The files whose path looks like this, with `*`, `?` and `[a-z]` in it, by their name.
  fn find(&self, pattern: &Path) -> Vec<PathBuf> {
    let mut found = vec![PathBuf::new()];
    for step in pattern.components() {
      let Component::Normal(step) = step else {
        found.iter_mut().for_each(|path| path.push(step));
        continue;
      };
      let step = step.to_string_lossy();
      let mut next = Vec::new();
      for path in found {
        if !step.contains(['*', '?', '[']) {
          next.push(path.join(&*step));
          continue;
        }
        let mut names = self.list(&path);
        names.sort_unstable();
        let fits = |name: &&String| {
          let is_hidden = name.starts_with('.') && !step.starts_with('.');
          !is_hidden && looks_like(name.as_bytes(), step.as_bytes())
        };
        next.extend(names.iter().filter(fits).map(|name| path.join(name)));
      }
      found = next;
    }
    found.retain(|path| self.is_file(path));
    found
  }
}

/// The files of this computer.
pub struct Disk;

impl Folder for Disk {
  fn read(&self, path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
    // A comment in an old encoding is no reason to stop.
    Ok(String::from_utf8_lossy(&bytes).into_owned())
  }

  fn list(&self, path: &Path) -> Vec<String> {
    let entries = std::fs::read_dir(path).into_iter().flatten().flatten();
    let names = entries.map(|entry| entry.file_name().to_string_lossy().into_owned());
    names.collect()
  }

  fn is_file(&self, path: &Path) -> bool {
    path.is_file()
  }
}

/// Whether a name fits a pattern of the shell. Tries each start once, so it can't take long.
fn looks_like(name: &[u8], pattern: &[u8]) -> bool {
  let (mut name_at, mut pattern_at) = (0, 0);
  // The last `*`, and how much of the name it had taken.
  let mut star = None;
  while name_at < name.len() {
    if pattern.get(pattern_at) == Some(&b'*') {
      star = Some((pattern_at, name_at));
      pattern_at += 1;
    } else if let Some(length) = one_letter(name, name_at, pattern, pattern_at) {
      name_at += 1;
      pattern_at += length;
    } else if let Some((at, taken)) = star {
      star = Some((at, taken + 1));
      (pattern_at, name_at) = (at + 1, taken + 1);
    } else {
      return false;
    }
  }
  let rest = pattern.get(pattern_at..).unwrap_or_default();
  rest.iter().all(|letter| *letter == b'*')
}

/// How long the part of the pattern is that fits this letter.
fn one_letter(name: &[u8], at: usize, pattern: &[u8], pattern_at: usize) -> Option<usize> {
  let letter = *name.get(at)?;
  let rest = pattern.get(pattern_at..)?;
  match rest.first()? {
    b'?' => Some(1),
    b'[' => {
      let end = rest.iter().skip(2).position(|other| *other == b']')? + 2;
      let set = rest.get(1..end)?;
      let (set, is_not) = match set.first() {
        Some(b'!' | b'^') => (set.get(1..)?, true),
        _ => (set, false),
      };
      let mut at = 0;
      let mut fits = false;
      while let Some(from) = set.get(at) {
        let to = set.get(at + 2).filter(|_| set.get(at + 1) == Some(&b'-'));
        fits |= (*from..=*to.unwrap_or(from)).contains(&letter);
        at += if to.is_some() { 3 } else { 1 };
      }
      (fits != is_not).then_some(end + 1)
    }
    other => (*other == letter).then_some(1),
  }
}

#[cfg(test)]
pub mod tests {
  use std::collections::{BTreeMap, BTreeSet};

  use super::*;

  pub struct Files(BTreeMap<PathBuf, String>);

  impl Files {
    pub fn of(files: &[(&str, &str)]) -> Self {
      let files = files.iter();
      Self(
        files
          .map(|(path, text)| (PathBuf::from(path), (*text).to_owned()))
          .collect(),
      )
    }
  }

  impl Folder for Files {
    fn read(&self, path: &Path) -> Result<String, String> {
      self
        .0
        .get(path)
        .cloned()
        .ok_or_else(|| "no such file".to_owned())
    }

    fn list(&self, path: &Path) -> Vec<String> {
      let below = self
        .0
        .keys()
        .filter_map(|file| file.strip_prefix(path).ok());
      let names = below.filter_map(|rest| rest.components().next());
      let names = names.map(|name| name.as_os_str().to_string_lossy().into_owned());
      names.collect::<BTreeSet<_>>().into_iter().collect()
    }

    fn is_file(&self, path: &Path) -> bool {
      self.0.contains_key(path)
    }
  }

  #[test]
  fn patterns_are_those_of_the_shell() {
    let fits = |name: &str, pattern: &str| looks_like(name.as_bytes(), pattern.as_bytes());
    assert!(fits("a.conf", "*.conf") && fits("a.conf", "a.?onf") && fits("a", "*"));
    assert!(fits("10-x.conf", "[0-9]*.conf") && !fits("x.conf", "[0-9]*.conf"));
    assert!(fits("b", "[!a]") && !fits("a", "[^a]") && fits("-", "[a-]"));
    assert!(!fits("a.conf.bak", "*.conf") && !fits("", "?") && fits("aXbXc", "a*X*c"));
    assert!(!fits("a", "[a") && !fits(&"a".repeat(5000), &"*a".repeat(50).replace("*a", "*ab")));
  }

  #[test]
  fn folders_can_be_patterns_too() {
    let files = Files::of(&[
      ("/n/a/x.conf", ""),
      ("/n/b/x.conf", ""),
      ("/n/.c/x.conf", ""),
    ]);
    let found = files.find(Path::new("/n/*/x.conf"));
    assert_eq!(
      found,
      [PathBuf::from("/n/a/x.conf"), PathBuf::from("/n/b/x.conf")]
    );
  }
}
