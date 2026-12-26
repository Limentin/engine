use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use sha_crypt::{PasswordVerifier, ShaCrypt};
use sha2::Sha256;
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;

/// Checking a password is slow on purpose, so only a few run at the same time. Otherwise anyone
/// could keep every thread busy.
const CHECKS: usize = 4;
/// Good passwords to remember, so that not every request takes that long.
const REMEMBERED: usize = 10_000;
/// Longer ones are refused: `bcrypt` would only look at the start.
const LONGEST: usize = 72;

/// The names and passwords of one file, as `htpasswd -B` writes them.
pub struct Passwords {
  file: PathBuf,
  stamp: Option<(SystemTime, u64)>,
  users: Arc<HashMap<String, String>>,
  /// For names that don't exist, so that they take as long as the others.
  stand_in: String,
  /// Fingerprints of names and passwords that were right, with a key that nobody else knows.
  good: Mutex<HashSet<[u8; 32]>>,
  secret: [u8; 32],
  checks: Semaphore,
}

impl Passwords {
  /// # Errors
  /// Says which line is wrong.
  pub fn load(file: &Path) -> Result<Self, String> {
    let wrong = |error: String| format!("{}: {error}", file.display());
    let stamp = stamp(file);
    let text = std::fs::read_to_string(file).map_err(|error| wrong(error.to_string()))?;
    let mut users = HashMap::new();
    for (number, line) in text.lines().enumerate() {
      let line = line.trim();
      if line.is_empty() || line.starts_with('#') {
        continue;
      }
      let Some((name, hash)) = line.split_once(':') else {
        return Err(wrong(format!("line {} is not name:hash", number + 1)));
      };
      let is_bcrypt = ["$2y$", "$2b$", "$2a$"]
        .iter()
        .any(|start| hash.starts_with(start))
        && hash.parse::<bcrypt::HashParts>().is_ok();
      let is_sha = ["$5$", "$6$"].iter().any(|start| hash.starts_with(start));
      if !is_bcrypt && !is_sha {
        return Err(wrong(format!(
          "line {}: only bcrypt and SHA-crypt are safe enough, write it again with htpasswd -B",
          number + 1
        )));
      }
      users.insert(name.to_owned(), hash.to_owned());
    }
    let mut secret = [0; 32];
    getrandom::fill(&mut secret).map_err(|error| error.to_string())?;
    let any = users.values().next().cloned();
    Ok(Self {
      file: file.to_owned(),
      stamp,
      stand_in: any.unwrap_or_default(),
      users: Arc::new(users),
      good: Mutex::default(),
      secret,
      checks: Semaphore::new(CHECKS),
    })
  }

  /// Whether the file is no longer the one that was read.
  #[must_use]
  pub fn has_new_file(&self) -> bool {
    stamp(&self.file) != self.stamp
  }

  /// The name, if the header `Authorization` has the right password for it.
  pub async fn check(&self, authorization: &str) -> Option<String> {
    let (scheme, value) = authorization.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
      return None;
    }
    let value = String::from_utf8(BASE64_STANDARD.decode(value.trim()).ok()?).ok()?;
    let (name, password) = value.split_once(':')?;
    let is_right = self.check_pair(name, password).await;
    is_right.then(|| name.to_owned())
  }

  /// Whether this is the password for a name, for clients that don't speak HTTP.
  pub async fn check_pair(&self, name: &str, password: &str) -> bool {
    // A file can't have a name with a colon, and two pairs would look the same.
    if password.len() > LONGEST || password.contains('\0') || name.contains(':') {
      return false;
    }
    let Some(fingerprint) = self.fingerprint(&format!("{name}:{password}")) else {
      return false;
    };
    if self.known().contains(&fingerprint) {
      return true;
    }
    let hash = self.users.get(name);
    let exists = hash.is_some();
    let hash = hash.unwrap_or(&self.stand_in).clone();
    let password = password.to_owned();
    let Ok(place) = self.checks.acquire().await else {
      return false;
    };
    let right = spawn_blocking(move || is_right(&password, &hash)).await;
    drop(place);
    if !exists || !right.unwrap_or(false) {
      return false;
    }
    let mut known = self.known();
    if known.len() >= REMEMBERED {
      known.clear();
    }
    known.insert(fingerprint);
    true
  }

  fn known(&self) -> std::sync::MutexGuard<'_, HashSet<[u8; 32]>> {
    self.good.lock().unwrap_or_else(PoisonError::into_inner)
  }

  fn fingerprint(&self, text: &str) -> Option<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&self.secret).ok()?;
    mac.update(text.as_bytes());
    Some(mac.finalize().into_bytes().into())
  }
}

fn stamp(file: &Path) -> Option<(SystemTime, u64)> {
  let about = std::fs::metadata(file).ok()?;
  Some((about.modified().ok()?, about.len()))
}

fn is_right(password: &str, hash: &str) -> bool {
  if hash.starts_with("$2") {
    return bcrypt::verify(password, hash).unwrap_or(false);
  }
  ShaCrypt::default()
    .verify_password(password.as_bytes(), hash)
    .is_ok()
}

#[cfg(test)]
mod tests {
  use super::*;

  /// `$6$` is from `openssl passwd -6 -salt abcdefgh secret`.
  fn file(test: &str, text: &str) -> PathBuf {
    let file = std::env::temp_dir().join(format!("limentin-users-{}-{test}", std::process::id()));
    std::fs::write(&file, text).expect("a file");
    file
  }

  fn header(name: &str, password: &str) -> String {
    format!(
      "Basic {}",
      BASE64_STANDARD.encode(format!("{name}:{password}"))
    )
  }

  #[tokio::test]
  async fn lets_in_whoever_knows_the_password() {
    let bcrypt = bcrypt::hash("secret", 4).expect("a hash");
    let path = file(
      "good",
      &format!("# us\nann:{bcrypt}\nbob:SHA\n").replace("SHA", SHA),
    );
    let users = Passwords::load(&path).expect("a file");
    for _ in 0..2 {
      for name in ["ann", "bob"] {
        let found = users.check(&header(name, "secret")).await;
        assert_eq!(found.as_deref(), Some(name));
        assert_eq!(users.check(&header(name, "Secret")).await, None);
      }
    }
    for bad in [
      "",
      "Basic",
      "Basic !",
      "Bearer x",
      &header("eve", "secret"),
      "Basic YQ==",
    ] {
      assert_eq!(users.check(bad).await, None, "{bad}");
    }
    assert_eq!(users.check(&header("ann", &"x".repeat(100))).await, None);
    let _ = std::fs::remove_file(path);
  }

  #[test]
  fn refuses_weak_hashes() {
    for hash in ["$apr1$x$y", "plain", "{SHA}abc", "$2y$10$short"] {
      let path = file("weak", &format!("ann:{hash}"));
      let error = Passwords::load(&path).err().expect("a weak one");
      assert!(error.contains("line 1"), "{error}");
      let _ = std::fs::remove_file(path);
    }
  }

  const SHA: &str = "$6$abcdefgh$ltjgWl6579NluT/Vi1nwEvcil.G5Nbc4NiXZaNGStk8PSwGfQv72N2CKPPrVACtLtip/cZ/1GM/O6IND4WQhG.";
}
