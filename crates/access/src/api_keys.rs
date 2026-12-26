//! Keys for programs, and how much each may use.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use limentin_base::{Utc, write_secret};
use limentin_config::{ApiKeys as Config, Period, Quota};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const DAY: u64 = 24 * 60 * 60;

/// Somebody with a key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Holder {
  pub name: String,
  pub plan: Option<String>,
}

pub struct ApiKeys {
  pub config: Config,
  /// By the hash of the key, so how long a search takes says nothing about a key.
  holders: HashMap<[u8; 32], Holder>,
  usage: Mutex<Usage>,
}

#[derive(Default)]
struct Usage {
  /// The start of the period in seconds since 1970, and the requests in it.
  used: HashMap<String, (u64, u32)>,
  is_new: bool,
}

/// What is left of a quota.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Left {
  pub quota: u32,
  pub requests: u32,
  /// Until the next period.
  pub seconds: u64,
  pub is_over: bool,
}

fn read_hash(text: &str) -> Option<[u8; 32]> {
  let mut hash = [0; 32];
  if text.len() != 64 {
    return None;
  }
  for (place, byte) in hash.iter_mut().enumerate() {
    let digits = text.get(place * 2..place * 2 + 2)?;
    *byte = u8::from_str_radix(digits, 16).ok()?;
  }
  Some(hash)
}

/// A new key, and the line for the file, which doesn't have the key itself in it.
///
/// # Errors
/// When the system has no random numbers, or the name can't be in the file.
pub fn new_api_key(name: &str, plan: Option<&str>) -> Result<(String, String), String> {
  let is_name = |text: &str| !text.is_empty() && !text.contains([':', '#', '\n', '\r']);
  if !is_name(name) || !plan.is_none_or(is_name) {
    return Err("a name has no : and no # in it".to_owned());
  }
  let mut random = [0; 32];
  getrandom::fill(&mut random).map_err(|error| error.to_string())?;
  let hex = |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
  // The start says what it is, for programs that look for secrets in the wrong places.
  let key = format!("lim_{}", hex(&random));
  let hash = hex(&Sha256::digest(&key));
  let plan = plan.map_or_else(String::new, |plan| format!(":{plan}"));
  Ok((key, format!("{name}:{hash}{plan}")))
}

impl ApiKeys {
  /// # Errors
  /// Says which line is wrong.
  pub fn load(config: Config, before: Option<&Self>) -> Result<Self, String> {
    let file = config.file.display();
    let text = std::fs::read_to_string(&config.file);
    let text = text.map_err(|error| format!("{file}: {error}"))?;
    let mut holders = HashMap::new();
    for (number, line) in text.lines().enumerate() {
      let line = line.trim();
      if line.is_empty() || line.starts_with('#') {
        continue;
      }
      let wrong = |why: &str| format!("{file}: line {}: {why}", number + 1);
      let mut parts = line.split(':');
      let (Some(name), Some(hash), plan, None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
      else {
        return Err(wrong("write name:hash or name:hash:plan"));
      };
      let hash = read_hash(hash).ok_or_else(|| {
        wrong("this is no hash. `limentin key <name>` makes a key and the line for it")
      })?;
      if let Some(plan) = plan.filter(|plan| !config.plans.contains_key(*plan)) {
        return Err(wrong(&format!("there is no plan named {plan}")));
      }
      let holder = Holder {
        name: name.to_owned(),
        plan: plan.map(str::to_owned),
      };
      if holders.insert(hash, holder).is_some() {
        return Err(wrong("this key is there twice"));
      }
    }
    let used = match (before, &config.usage_file) {
      (Some(before), _) => before.usage().used.clone(),
      (None, Some(file)) => read_usage(file)?,
      (None, None) => HashMap::new(),
    };
    Ok(Self {
      config,
      holders,
      usage: Mutex::new(Usage {
        used,
        is_new: false,
      }),
    })
  }

  fn usage(&self) -> MutexGuard<'_, Usage> {
    self.usage.lock().unwrap_or_else(PoisonError::into_inner)
  }

  #[must_use]
  pub fn find(&self, key: &str) -> Option<&Holder> {
    let hash: [u8; 32] = Sha256::digest(key).into();
    self.holders.get(&hash)
  }

  /// Takes one request from the quota of somebody. `None` if there is none.
  pub fn take(&self, holder: &Holder, now: SystemTime) -> Option<Left> {
    let quota = self.config.plans.get(holder.plan.as_ref()?)?;
    let (start, end) = period(quota.per, now);
    let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut usage = self.usage();
    // Two keys of the same name share it. There are never more names than lines in the file.
    let used = usage.used.entry(holder.name.clone()).or_default();
    if used.0 != start {
      *used = (start, 0);
    }
    let is_over = used.1 >= quota.requests;
    if !is_over {
      used.1 += 1;
    }
    let left = Left {
      quota: quota.requests,
      requests: quota.requests.saturating_sub(used.1),
      seconds: end.saturating_sub(now.as_secs()),
      is_over,
    };
    usage.is_new |= !is_over;
    Some(left)
  }

  #[must_use]
  pub fn quota(&self, holder: &Holder) -> Option<&Quota> {
    self.config.plans.get(holder.plan.as_ref()?)
  }

  /// Writes down what is used up, if that changed. It reads and writes files.
  ///
  /// # Errors
  /// Names the file.
  pub fn save(&self) -> Result<(), String> {
    let Some(file) = &self.config.usage_file else {
      return Ok(());
    };
    let names: Vec<&String> = self.holders.values().map(|holder| &holder.name).collect();
    let text = {
      let mut usage = self.usage();
      if !std::mem::take(&mut usage.is_new) {
        return Ok(());
      }
      usage.used.retain(|name, _| names.contains(&name));
      let used = usage.used.iter();
      let used = used.map(|(name, (start, count))| (name.clone(), json!([start, count])));
      Value::Object(used.collect()).to_string()
    };
    write_secret(file, &text).inspect_err(|_| self.usage().is_new = true)
  }
}

fn read_usage(file: &Path) -> Result<HashMap<String, (u64, u32)>, String> {
  match std::fs::read_to_string(file) {
    // Before the first request.
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
    Err(error) => Err(format!("{}: {error}", file.display())),
    Ok(text) => serde_json::from_str(&text)
      .map_err(|_| format!("{}: this is no usage of ours", file.display())),
  }
}

/// The first second of the period around `now`, and the first one after it.
fn period(per: Period, now: SystemTime) -> (u64, u64) {
  let seconds = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
  let every = |length: u64| {
    let start = seconds - seconds % length;
    (start, start + length)
  };
  match per {
    Period::Minute => every(60),
    Period::Hour => every(60 * 60),
    Period::Day => every(DAY),
    Period::Month => {
      let day = |day: u64| {
        let date = Utc::from(UNIX_EPOCH + Duration::from_secs(day * DAY)).date();
        date
          .rsplit('-')
          .next()
          .and_then(|day| day.parse::<u64>().ok())
      };
      let today = seconds / DAY;
      let start = (today + 1).saturating_sub(day(today).unwrap_or(1));
      let end = (start + 28..=start + 31).find(|next| day(*next) == Some(1));
      (start * DAY, end.unwrap_or(start + 31) * DAY)
    }
  }
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;
  use std::fs;
  use std::path::PathBuf;

  use super::*;

  fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
  }

  fn config(name: &str, lines: &str) -> Config {
    let folder = std::env::temp_dir().join(format!("limentin-{}-{name}", std::process::id()));
    fs::create_dir_all(&folder).expect("a folder");
    let file = folder.join("keys");
    fs::write(&file, lines).expect("a file");
    let quota = Quota {
      requests: 2,
      per: Period::Day,
    };
    Config {
      name: "k".try_into().expect("a name"),
      file,
      from: None,
      plans: BTreeMap::from([("small".to_owned(), quota)]),
      usage_file: Some(folder.join("usage")),
    }
  }

  fn clean(config: &Config) {
    let folder: Option<PathBuf> = config.file.parent().map(Into::into);
    let _ = fs::remove_dir_all(folder.expect("a folder"));
  }

  #[test]
  fn a_key_opens_and_nothing_like_it() {
    let (key, line) = new_api_key("shop", Some("small")).expect("a key");
    assert!(!line.contains(key.trim_start_matches("lim_")));
    let config = config("open", &format!("# keys\n\n{line}\n"));
    let keys = ApiKeys::load(config.clone(), None).expect("keys");
    let holder = keys.find(&key).expect("a holder");
    assert_eq!(holder.name, "shop");
    for wrong in ["", "lim_", key.get(1..).expect("a rest"), &line] {
      assert_eq!(keys.find(wrong), None);
    }
    clean(&config);
    assert!(new_api_key("a:b", None).is_err());
  }

  #[test]
  fn a_wrong_line_is_named() {
    let hash = "a".repeat(64);
    for (line, why) in [
      ("shop".to_owned(), "write name:hash"),
      ("shop:secret".to_owned(), "this is no hash"),
      (format!("shop:{hash}:big"), "no plan named big"),
      (format!("shop:{hash}\nother:{hash}"), "twice"),
    ] {
      let config = config("wrong", &line);
      let error = ApiKeys::load(config.clone(), None).err().expect(why);
      assert!(error.contains(why), "{error}");
      clean(&config);
    }
  }

  #[test]
  fn a_quota_ends_and_begins_again_and_survives_a_restart() {
    let (key, line) = new_api_key("shop", Some("small")).expect("a key");
    let config = config("quota", &line);
    let keys = ApiKeys::load(config.clone(), None).expect("keys");
    let holder = keys.find(&key).expect("a holder").clone();
    let take = |keys: &ApiKeys, now: u64| {
      let left = keys.take(&holder, at(now)).expect("a quota");
      (left.requests, left.is_over)
    };
    assert_eq!(take(&keys, 10), (1, false));
    keys.save().expect("a file");
    let again = ApiKeys::load(config.clone(), None).expect("keys");
    assert_eq!(take(&again, DAY - 1), (0, false));
    assert_eq!(take(&again, DAY - 1), (0, true));
    let reloaded = ApiKeys::load(config.clone(), Some(&again)).expect("keys");
    assert_eq!(take(&reloaded, DAY - 1), (0, true));
    assert_eq!(take(&reloaded, DAY), (1, false));
    clean(&config);
  }

  #[test]
  fn knows_when_periods_begin() {
    // 2024-02-29T23:59:59
    let now = at(1_709_251_199);
    assert_eq!(period(Period::Minute, now), (1_709_251_140, 1_709_251_200));
    assert_eq!(period(Period::Day, now), (1_709_164_800, 1_709_251_200));
    // 2024-02-01 and 2024-03-01
    assert_eq!(period(Period::Month, now), (1_706_745_600, 1_709_251_200));
    let next = period(Period::Month, at(1_709_251_200));
    assert_eq!(next, (1_709_251_200, 1_709_251_200 + 31 * DAY));
  }
}
