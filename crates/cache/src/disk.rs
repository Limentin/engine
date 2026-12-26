//! Answers in files. Each has two: `<name>.body`, and `<name>.meta` with everything else as JSON.
//! The second one is written last, so an answer without it was never finished.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};

use crate::freshness::Freshness;
use crate::kept::Kept;
use crate::store::{Entry, Key, Stored};

/// Changes when old files can no longer be read.
const VERSION: u32 = 1;

#[derive(Deserialize, Serialize)]
struct Meta {
  version: u32,
  address: String,
  more: String,
  vary: Vec<(String, Option<String>)>,
  status: u16,
  headers: Vec<(String, String)>,
  tags: Vec<String>,
  names: Vec<String>,
  /// Milliseconds since 1970, and then milliseconds.
  received: u64,
  age: u64,
  lifetime: u64,
  on_error: u64,
  while_refresh: u64,
  always_asks: bool,
  strict: bool,
  is_guess: bool,
  length: u64,
  checksum: u32,
}

fn milliseconds(time: Duration) -> u64 {
  u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

fn bad(what: &str) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

pub struct Disk {
  folder: PathBuf,
}

impl Disk {
  pub fn new(folder: &Path) -> Self {
    Self {
      folder: folder.to_owned(),
    }
  }

  /// In one of 256 folders, because some systems get slow with many files in one.
  fn path(&self, name: &str, kind: &str) -> PathBuf {
    let folder = self.folder.join(name.get(..2).unwrap_or("00"));
    folder.join(format!("{name}.{kind}"))
  }

  /// Returns the name of the new file and its size. `None` if it can't be written as text.
  pub fn write(&self, entry: &Entry, body: &Bytes) -> io::Result<Option<(String, u64)>> {
    let headers = entry.headers.iter().map(|(name, value)| {
      let value = value.to_str().ok()?;
      Some((name.as_str().to_owned(), value.to_owned()))
    });
    let Some(headers) = headers.collect::<Option<Vec<_>>>() else {
      return Ok(None);
    };
    let length = u64::try_from(body.len()).map_err(io::Error::other)?;
    let vary = entry.vary.iter();
    let fresh = &entry.freshness;
    let received = fresh.received.duration_since(UNIX_EPOCH);
    let meta = Meta {
      version: VERSION,
      address: entry.key.address.to_string(),
      more: entry.key.more.to_string(),
      vary: vary
        .map(|(name, value)| (name.as_str().to_owned(), value.clone()))
        .collect(),
      status: entry.status.as_u16(),
      headers,
      tags: entry.tags.clone(),
      names: entry.names.clone(),
      received: milliseconds(received.unwrap_or_default()),
      age: milliseconds(fresh.age),
      lifetime: milliseconds(fresh.lifetime),
      on_error: milliseconds(fresh.on_error),
      while_refresh: milliseconds(fresh.while_refresh),
      always_asks: fresh.always_asks,
      strict: fresh.strict,
      is_guess: fresh.is_guess,
      length,
      checksum: crc32fast::hash(body),
    };
    let meta = serde_json::to_vec(&meta).map_err(io::Error::other)?;
    let size = length + u64::try_from(meta.len()).map_err(io::Error::other)?;
    let name = format!("{:032x}", fastrand::u128(..));
    let place = self.path(&name, "body");
    if let Some(folder) = place.parent() {
      std::fs::create_dir_all(folder)?;
    }
    let written = std::fs::write(&place, body).and_then(|()| {
      let new = self.path(&name, "new");
      std::fs::write(&new, &meta)?;
      std::fs::rename(new, self.path(&name, "meta"))
    });
    if let Err(error) = written {
      self.remove(&name);
      return Err(error);
    }
    Ok(Some((name, size)))
  }

  pub fn remove(&self, name: &str) {
    for kind in ["meta", "body", "new"] {
      // It may be gone already, and what stays is found at the next start.
      let _ = std::fs::remove_file(self.path(name, kind));
    }
  }

  fn read_meta(&self, name: &str) -> io::Result<(Meta, u64)> {
    let text = std::fs::read(self.path(name, "meta"))?;
    let meta: Meta = serde_json::from_slice(&text).map_err(io::Error::other)?;
    if meta.version != VERSION {
      return Err(bad("another version"));
    }
    let size = meta.length + u64::try_from(text.len()).map_err(io::Error::other)?;
    Ok((meta, size))
  }

  pub fn read(&self, stored: &Stored, born: u64) -> io::Result<Entry> {
    let (meta, _) = self.read_meta(&stored.name)?;
    let body = std::fs::read(self.path(&stored.name, "body"))?;
    let is_whole = u64::try_from(body.len()).is_ok_and(|length| length == meta.length);
    if !is_whole || crc32fast::hash(&body) != meta.checksum {
      return Err(bad("the body is not what was written"));
    }
    let mut headers = HeaderMap::new();
    for (name, value) in &meta.headers {
      let name: HeaderName = name.parse().map_err(io::Error::other)?;
      headers.append(
        name,
        HeaderValue::from_str(value).map_err(io::Error::other)?,
      );
    }
    let time = Duration::from_millis;
    let received = UNIX_EPOCH.checked_add(time(meta.received));
    Ok(Entry {
      key: stored.key.clone(),
      vary: stored.vary.clone(),
      status: StatusCode::from_u16(meta.status).map_err(io::Error::other)?,
      headers,
      freshness: Freshness {
        received: received.unwrap_or_else(SystemTime::now),
        age: time(meta.age),
        lifetime: time(meta.lifetime),
        on_error: time(meta.on_error),
        while_refresh: time(meta.while_refresh),
        always_asks: meta.always_asks,
        strict: meta.strict,
        is_guess: meta.is_guess,
      },
      tags: meta.tags,
      names: meta.names,
      body: Arc::new(Kept::whole(body.into())),
      length: Some(meta.length),
      born,
    })
  }

  /// Finds what an earlier run left, the oldest first, and removes what is no whole answer. It only
  /// touches files that have such names as it gives.
  pub fn scan(&self, mut found: impl FnMut(Stored)) -> io::Result<()> {
    let mut names = Vec::new();
    for folder in std::fs::read_dir(&self.folder)? {
      let folder = folder?;
      let is_ours = |name: &str| name.len() == 2 && is_hex(name);
      if !folder.file_name().to_str().is_some_and(is_ours) || !folder.file_type()?.is_dir() {
        continue;
      }
      for file in std::fs::read_dir(folder.path())? {
        let file = file?;
        let name = file.file_name();
        let Some((name, kind)) = name.to_str().and_then(|name| name.split_once('.')) else {
          continue;
        };
        if name.len() != 32 || !is_hex(name) {
          continue;
        }
        match kind {
          "meta" => {
            let changed = file.metadata().and_then(|about| about.modified());
            names.push((changed.unwrap_or(UNIX_EPOCH), name.to_owned()));
          }
          "body" if !self.path(name, "meta").exists() && is_old(&file) => self.remove(name),
          "new" if is_old(&file) => self.remove(name),
          _ => {}
        }
      }
    }
    names.sort();
    for (_, name) in names {
      let read = self.read_meta(&name).and_then(|(meta, size)| {
        let vary = meta.vary.into_iter().map(|(name, value)| {
          let name = name.parse::<HeaderName>().map_err(io::Error::other)?;
          Ok((name, value))
        });
        Ok(Stored {
          key: Key {
            address: meta.address.into(),
            more: meta.more.into(),
          },
          vary: vary.collect::<io::Result<_>>()?,
          tags: meta.tags,
          name: name.clone(),
          size,
        })
      });
      match read {
        Ok(stored) => found(stored),
        Err(_) => self.remove(&name),
      }
    }
    Ok(())
  }
}

fn is_hex(name: &str) -> bool {
  let mut bytes = name.bytes();
  bytes.all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Not one that is being written now.
fn is_old(file: &std::fs::DirEntry) -> bool {
  let changed = file.metadata().and_then(|about| about.modified());
  let age = changed.ok().and_then(|changed| changed.elapsed().ok());
  age.is_some_and(|age| age > Duration::from_secs(60))
}
