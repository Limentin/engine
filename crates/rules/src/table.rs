use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use limentin_base::Name;
use limentin_config::{Network, Table, TableKind, Template, read_range};
use maxminddb::{PathElement, Reader};

/// The lookup tables of a config, with their files read.
#[derive(Default)]
pub struct Tables(HashMap<Name, One>);

struct One {
  settings: Table,
  file: Option<(PathBuf, Option<Stamp>)>,
  read: Read,
  /// What the config API changed, on top of the config: a value, or nothing for a removed one.
  /// It stays when the config is read again.
  changes: Changes,
}

type Changes = Arc<RwLock<Changed>>;
type Stamp = (SystemTime, u64);

/// A change as gateways tell each other: the table, the key, the value and when it was made, in
/// milliseconds since 1970.
pub type TableChange = (String, String, Option<String>, u64);

#[derive(Default)]
struct Changed {
  written: BTreeMap<String, (Option<String>, u64)>,
  /// `written`, or the config with it, ready to be asked.
  read: Option<Read>,
}

/// Entries in the form that is quick to ask.
#[derive(Clone)]
enum Read {
  /// With small letters if `A` and `a` are the same key.
  Text {
    entries: HashMap<String, String>,
    ignore_case: bool,
  },
  /// Sorted by their start.
  Ranges(Vec<(u64, u64, String)>),
  /// By the length of the prefix, the longest first.
  Networks(Vec<(u8, HashMap<u128, String>)>),
  Places(Arc<Reader<Vec<u8>>>, Vec<String>),
}

impl Tables {
  /// Reads files, so not for a thread that serves requests.
  ///
  /// # Errors
  /// Says which file is wrong.
  pub fn load(tables: &[Table], before: Option<&Self>) -> Result<Self, String> {
    let mut all = HashMap::new();
    for table in tables {
      let changes = before
        .and_then(|before| before.0.get(&table.name))
        .filter(|one| one.settings.kind == table.kind)
        .map(|one| Arc::clone(&one.changes))
        .unwrap_or_default();
      let mut one = One {
        file: table.file.clone().map(|file| {
          let stamp = stamp(&file);
          (file, stamp)
        }),
        read: Read::Ranges(Vec::new()),
        settings: table.clone(),
        changes,
      };
      let entries = one
        .entries()
        .map_err(|error| format!("table {}: {error}", table.name))?;
      one.read = match &table.kind {
        TableKind::Place(path) => Read::Places(one.places()?, path.clone()),
        kind => Read::new(kind, &entries),
      };
      one.refresh(entries);
      all.insert(table.name.clone(), one);
    }
    Ok(Self(all))
  }

  /// What tells the keys of a table apart.
  #[must_use]
  pub fn key(&self, name: &Name) -> Option<&Template> {
    self.0.get(name).map(|one| &one.settings.by)
  }

  #[must_use]
  pub fn find(&self, name: &Name, key: &str) -> Option<String> {
    let one = self.0.get(name)?;
    let changed = one.changes.read().unwrap_or_else(PoisonError::into_inner);
    let found = changed.read.as_ref().unwrap_or(&one.read).find(key);
    let by_pattern = || {
      let mut patterns = one.settings.patterns.iter();
      let (_, value) = patterns.find(|(pattern, _)| pattern.is_in(key))?;
      Some(value.clone())
    };
    let found = found.or_else(by_pattern);
    Some(found.unwrap_or_else(|| one.settings.default.clone()))
  }

  /// Whether a file is no longer the one that was read.
  #[must_use]
  pub fn have_new_files(&self) -> bool {
    let mut files = self.0.values().filter_map(|one| one.file.as_ref());
    files.any(|(file, before)| stamp(file) != *before)
  }

  /// Changes one entry until the gateway stops. Without a value, it is removed.
  ///
  /// # Errors
  /// When there is no such table, or it can't have this key.
  pub fn change(
    &self,
    name: &str,
    key: &str,
    value: Option<String>,
  ) -> Result<TableChange, String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |now| now.as_millis());
    let now = u64::try_from(now).unwrap_or(0);
    let change = (name.to_owned(), key.to_owned(), value, now);
    self.hear(change.clone())?;
    Ok(change)
  }

  /// Makes a change that began on another gateway. The latest one counts.
  ///
  /// # Errors
  /// When there is no such table, or it can't have this key.
  pub fn hear(&self, (name, key, value, at): TableChange) -> Result<(), String> {
    let one = self.one(&name)?;
    one.settings.kind.check(&key)?;
    let entries = one.entries()?;
    {
      let mut changes = one.changes.write().unwrap_or_else(PoisonError::into_inner);
      let known = changes.written.get(&key);
      if known.is_some_and(|known| (known.1, &known.0) >= (at, &value)) {
        return Ok(());
      }
      changes.written.insert(key, (value, at));
    }
    one.refresh(entries);
    Ok(())
  }

  /// All changes since the start.
  #[must_use]
  pub fn changes(&self) -> Vec<TableChange> {
    let mut all = Vec::new();
    for (name, one) in &self.0 {
      let changes = one.changes.read().unwrap_or_else(PoisonError::into_inner);
      let written = changes.written.iter();
      all.extend(
        written.map(|(key, (value, at))| (name.to_string(), key.clone(), value.clone(), *at)),
      );
    }
    all
  }

  /// All entries, with the changes.
  ///
  /// # Errors
  /// When there is no such table, or its file can't be read.
  pub fn list(&self, name: &str) -> Result<BTreeMap<String, String>, String> {
    let one = self.one(name)?;
    let mut entries = one.entries()?;
    let changes = one.changes.read().unwrap_or_else(PoisonError::into_inner);
    apply(&mut entries, &changes.written);
    Ok(entries)
  }

  fn one(&self, name: &str) -> Result<&One, String> {
    let mut all = self.0.iter();
    all
      .find(|(other, _)| other.as_str() == name)
      .map(|(_, one)| one)
      .ok_or_else(|| format!("there is no table named {name:?}"))
  }
}

fn apply(
  entries: &mut BTreeMap<String, String>,
  changes: &BTreeMap<String, (Option<String>, u64)>,
) {
  for (key, (value, _)) in changes {
    match value {
      Some(value) => drop(entries.insert(key.clone(), value.clone())),
      None => drop(entries.remove(key)),
    }
  }
}

fn stamp(file: &PathBuf) -> Option<Stamp> {
  let about = std::fs::metadata(file).ok()?;
  Some((about.modified().ok()?, about.len()))
}

impl One {
  /// Those of the config and of the file, which wins.
  fn entries(&self) -> Result<BTreeMap<String, String>, String> {
    let mut entries: BTreeMap<String, String> = self.settings.entries.iter().cloned().collect();
    let Some((file, _)) = &self.file else {
      return Ok(entries);
    };
    if matches!(self.settings.kind, TableKind::Place(_)) {
      return Ok(entries);
    }
    let wrong = |error: String| format!("{}: {error}", file.display());
    let text = std::fs::read_to_string(file).map_err(|error| wrong(error.to_string()))?;
    for (number, line) in text.lines().enumerate() {
      let line = line.trim();
      if line.is_empty() || line.starts_with('#') {
        continue;
      }
      let (key, value) = line
        .split_once(|c: char| c == ',' || c.is_whitespace())
        .unwrap_or((line, "1"));
      let check = self.settings.kind.check(key);
      check.map_err(|error| wrong(format!("line {}: {error}", number + 1)))?;
      entries.insert(key.to_owned(), value.trim().to_owned());
    }
    Ok(entries)
  }

  fn places(&self) -> Result<Arc<Reader<Vec<u8>>>, String> {
    let file = self.settings.file.as_ref().ok_or("it has no file")?;
    let wrong = |error: String| format!("{}: {error}", file.display());
    let bytes = std::fs::read(file).map_err(|error| wrong(error.to_string()))?;
    let reader = Reader::from_source(bytes).map_err(|error| wrong(error.to_string()))?;
    Ok(Arc::new(reader))
  }

  /// Puts the changes on top of the entries.
  fn refresh(&self, mut entries: BTreeMap<String, String>) {
    let mut changes = self.changes.write().unwrap_or_else(PoisonError::into_inner);
    if changes.written.is_empty() {
      return;
    }
    apply(&mut entries, &changes.written);
    changes.read = Some(Read::new(&self.settings.kind, &entries));
  }
}

impl Read {
  fn new(kind: &TableKind, entries: &BTreeMap<String, String>) -> Self {
    let entries = entries.iter().map(|(key, value)| (key, value.clone()));
    match kind {
      TableKind::Range => {
        let range =
          |(key, value): (&String, String)| read_range(key).map(|(from, to)| (from, to, value));
        let mut ranges: Vec<_> = entries.filter_map(range).collect();
        ranges.sort_unstable();
        Self::Ranges(ranges)
      }
      TableKind::Network => {
        let mut by_length: BTreeMap<u8, HashMap<u128, String>> = BTreeMap::new();
        for (key, value) in entries {
          if let Some(network) = Network::parse(key) {
            let (bits, length) = network.in_ipv6();
            by_length.entry(length).or_default().insert(bits, value);
          }
        }
        Self::Networks(by_length.into_iter().rev().collect())
      }
      TableKind::Text { ignore_case: true } => Self::Text {
        entries: entries
          .map(|(key, value)| (key.to_lowercase(), value))
          .collect(),
        ignore_case: true,
      },
      TableKind::Text { ignore_case: false } | TableKind::Place(_) => Self::Text {
        entries: entries.map(|(key, value)| (key.clone(), value)).collect(),
        ignore_case: false,
      },
    }
  }

  fn find(&self, key: &str) -> Option<String> {
    match self {
      Self::Text {
        entries,
        ignore_case: true,
      } => entries.get(&key.to_lowercase()).cloned(),
      Self::Text { entries, .. } => entries.get(key).cloned(),
      Self::Ranges(ranges) => {
        let number: u64 = key.parse().ok()?;
        let after = ranges.partition_point(|(from, _, _)| *from <= number);
        // The one that starts last, if it reaches that far.
        ranges
          .get(..after)?
          .iter()
          .rev()
          .find(|(_, to, _)| number <= *to)
          .map(|(_, _, value)| value.clone())
      }
      Self::Networks(by_length) => {
        let address: IpAddr = key.parse().ok()?;
        by_length.iter().find_map(|(length, networks)| {
          networks
            .get(&Network::first_in_ipv6(address, *length))
            .cloned()
        })
      }
      Self::Places(reader, path) => {
        let found = reader.lookup(key.parse().ok()?).ok()?;
        let path: Vec<PathElement> = path
          .iter()
          .map(|step| {
            step
              .parse()
              .map_or(PathElement::Key(step), PathElement::Index)
          })
          .collect();
        match found.decode_path::<serde_json::Value>(&path).ok()?? {
          serde_json::Value::String(text) => Some(text),
          other => Some(other.to_string()),
        }
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use limentin_config::RegularExpression;

  use super::*;

  fn table(kind: TableKind, entries: &[(&str, &str)]) -> Table {
    Table {
      name: Name::try_from("t").expect("a name"),
      by: Template::parse("${client}").expect("a template"),
      kind,
      entries: entries
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect(),
      patterns: Vec::new(),
      file: None,
      default: "-".to_owned(),
    }
  }

  fn find(tables: &Tables, key: &str) -> String {
    let name = Name::try_from("t").expect("a name");
    tables.find(&name, key).expect("a table")
  }

  #[test]
  fn the_narrowest_network_wins() {
    let entries = [
      ("10.0.0.0/8", "wide"),
      ("10.1.0.0/16", "narrow"),
      ("10.1.2.3", "one"),
      ("fd00::/8", "six"),
      ("0.0.0.0/0", "any four"),
    ];
    let tables = Tables::load(&[table(TableKind::Network, &entries)], None).expect("a table");
    for (address, wanted) in [
      ("10.200.0.1", "wide"),
      ("10.1.9.9", "narrow"),
      ("10.1.2.3", "one"),
      ("::ffff:10.1.2.3", "one"),
      ("fd12::1", "six"),
      ("8.8.8.8", "any four"),
      ("2001::1", "-"),
      ("nobody", "-"),
    ] {
      assert_eq!(find(&tables, address), wanted, "{address}");
    }
  }

  #[test]
  fn ranges_hold_both_ends() {
    let entries = [("1-10", "low"), ("5-6", "inside"), ("20", "twenty")];
    let tables = Tables::load(&[table(TableKind::Range, &entries)], None).expect("a table");
    for (number, wanted) in [
      ("0", "-"),
      ("1", "low"),
      ("5", "inside"),
      ("6", "inside"),
      ("10", "low"),
      ("11", "-"),
      ("20", "twenty"),
      ("x", "-"),
    ] {
      assert_eq!(find(&tables, number), wanted, "{number}");
    }
  }

  #[test]
  fn changes_stay_when_the_config_is_read_again() {
    let text = [table(
      TableKind::Text { ignore_case: false },
      &[("a", "1"), ("b", "2")],
    )];
    let first = Tables::load(&text, None).expect("a table");
    first
      .change("t", "a", Some("9".to_owned()))
      .expect("a change");
    first.change("t", "b", None).expect("a change");
    assert!(first.change("other", "a", None).is_err());
    let second = Tables::load(&text, Some(&first)).expect("a table");
    for tables in [&first, &second] {
      assert_eq!(find(tables, "a"), "9");
      assert_eq!(find(tables, "b"), "-");
      assert_eq!(tables.list("t").expect("a list").len(), 1);
    }
    let networks = Tables::load(&[table(TableKind::Network, &[])], None).expect("a table");
    assert!(networks.change("t", "home", Some(String::new())).is_err());
  }

  #[test]
  fn reads_entries_from_a_file_and_notices_a_new_one() {
    let file = std::env::temp_dir().join(format!("limentin-table-{}", std::process::id()));
    std::fs::write(&file, "# comment\n\na one two\nb,2\nc\n").expect("a file");
    let mut text = table(
      TableKind::Text { ignore_case: false },
      &[("a", "old"), ("d", "4")],
    );
    text.file = Some(file.clone());
    let tables = Tables::load(std::slice::from_ref(&text), None).expect("a table");
    for (key, value) in [("a", "one two"), ("b", "2"), ("c", "1"), ("d", "4")] {
      assert_eq!(find(&tables, key), value);
    }
    assert!(!tables.have_new_files());
    std::fs::write(&file, "a 5").expect("a file");
    assert!(tables.have_new_files());
    text.kind = TableKind::Network;
    let error = Tables::load(&[text], None).err().expect("a is no network");
    assert!(error.contains("line 1"), "{error}");
    let _ = std::fs::remove_file(file);
  }

  #[test]
  fn patterns_are_asked_in_their_order_after_the_entries() {
    let entries = [("Safari", "1"), ("curl/8", "2")];
    let mut table = table(TableKind::Text { ignore_case: true }, &entries);
    for (pattern, value) in [("(?i)bot", "bot"), ("^curl", "tool"), ("^c", "never")] {
      let pattern = RegularExpression::parse(pattern).expect("a pattern");
      table.patterns.push((pattern, value.to_owned()));
    }
    let tables = Tables::load(&[table], None).expect("tables");
    assert_eq!(find(&tables, "SAFARI"), "1");
    assert_eq!(find(&tables, "CURL/8"), "2");
    assert_eq!(find(&tables, "GoodBot/1"), "bot");
    assert_eq!(find(&tables, "curl/9"), "tool");
    assert_eq!(find(&tables, "firefox"), "-");
  }
}
