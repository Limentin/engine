//! Keeps answers for the next one who asks (RFC 9111). For each address, only one request at a time
//! goes to the server, however many clients wait for it.

mod disk;
mod fetch;
mod flight;
mod freshness;
mod kept;
mod key;
mod parts;
mod store;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty};
use limentin_base::QuietLog;
use limentin_config::Caching;
use limentin_request::{Piece, fit_to_request};
use serde::Serialize;
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;

use crate::disk::Disk;
use crate::fetch::asks_to_check;
use crate::flight::{Flights, Got};
use crate::freshness::{State, Wish, may_be_personal};
use crate::kept::Reader;
use crate::store::{Entry, Store};

pub use fetch::{Body, Fetched, How, Source};
pub use key::{Seen, address, read};
pub use store::{Key, Purge};

/// Files that are written at the same time. If more would have to be, the answers are only kept in
/// memory.
const MOST_WRITES: usize = 32;

static DISK: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// What a client wants.
#[derive(Clone)]
pub struct Request {
  pub key: Key,
  /// As the server gets them.
  pub headers: HeaderMap,
  /// Whether it is `HEAD`. Otherwise, it is `GET`.
  pub is_head: bool,
  pub rules: Arc<Caching>,
}

/// What it gets.
pub enum Answer<S: Source> {
  Kept {
    response: Response<Body>,
    names: Vec<String>,
    how: How,
  },
  /// It was fetched, but only for this client.
  Passed(Fetched<S::More>),
  /// The cache can't help: the request goes on as it is.
  Yourself,
  /// It isn't there, and the client wants nothing else.
  Nothing,
  Trouble(S::Trouble),
}

/// How much there is now.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct Size {
  pub entries: usize,
  pub bytes: u64,
  pub entries_on_disk: usize,
  pub bytes_on_disk: u64,
}

/// For people who look at the gateway.
#[derive(Clone, Debug, Serialize)]
pub struct CacheStatus {
  pub name: String,
  /// By where the answers came from.
  pub requests: BTreeMap<&'static str, u64>,
  #[serde(flatten)]
  pub size: Size,
}

/// `T` is why the server gave no answer.
pub struct Cache<T> {
  pub config: limentin_config::Cache,
  store: Store,
  disk: Option<Arc<Disk>>,
  writes: Semaphore,
  flights: Flights<T>,
  /// Bytes of answers that are on their way.
  coming: AtomicU64,
  counts: [AtomicU64; How::ALL.len()],
}

impl<T: Clone + Send + Sync + 'static> Cache<T> {
  /// Finds in the background what an earlier run left on disk.
  #[must_use]
  pub fn start(config: limentin_config::Cache) -> Arc<Self> {
    let disk = config.disk.as_ref();
    let (most, answers) = disk.map_or((0, 0), |disk| (disk.most, disk.answers));
    let cache = Arc::new(Self {
      store: Store::new(config.memory, most, answers),
      disk: disk.map(|disk| Arc::new(Disk::new(&disk.folder))),
      config,
      writes: Semaphore::new(MOST_WRITES),
      flights: Flights::default(),
      coming: AtomicU64::new(0),
      counts: std::array::from_fn(|_| AtomicU64::new(0)),
    });
    if let Some(disk) = cache.disk.clone() {
      let cache = Arc::clone(&cache);
      spawn_blocking(move || {
        let born = cache.store.now();
        let found = disk.scan(|stored| {
          for name in cache.store.put_on_disk(stored, born, true) {
            disk.remove(&name);
          }
        });
        if let Err(error) = found
          && error.kind() != std::io::ErrorKind::NotFound
        {
          DISK.error(&format!("cache {}: {error}", cache.config.name));
        }
      });
    }
    cache
  }

  /// How often clients got their answers in each way.
  pub fn counts(&self) -> impl Iterator<Item = (How, u64)> {
    let counts = self.counts.iter().map(|one| one.load(Ordering::Relaxed));
    How::ALL.into_iter().zip(counts)
  }

  pub fn size(&self) -> Size {
    Size {
      entries: self.store.entries.load(Ordering::Relaxed),
      bytes: self.store.memory.load(Ordering::Relaxed),
      entries_on_disk: self.store.entries_on_disk.load(Ordering::Relaxed),
      bytes_on_disk: self.store.disk.load(Ordering::Relaxed),
    }
  }

  pub fn status(&self) -> CacheStatus {
    CacheStatus {
      name: self.config.name.to_string(),
      requests: self
        .counts()
        .map(|(how, count)| (how.name(), count))
        .collect(),
      size: self.size(),
    }
  }

  fn count(&self, how: How) {
    let mut counts = How::ALL.iter().zip(&self.counts);
    if let Some((_, count)) = counts.find(|(one, _)| **one == how) {
      count.fetch_add(1, Ordering::Relaxed);
    }
  }

  /// Returns how many answers are gone.
  pub fn purge(&self, purge: &Purge) -> usize {
    let (count, names) = self.store.purge(purge);
    self.remove(names);
    count
  }

  fn remove(&self, names: Vec<String>) {
    if let Some(disk) = self.disk.clone().filter(|_| !names.is_empty()) {
      spawn_blocking(move || {
        for name in names {
          disk.remove(&name);
        }
      });
    }
  }

  /// `source` is only asked for when the request has to leave.
  pub async fn answer<S: Source<Trouble = T>>(
    self: &Arc<Self>,
    source: impl FnOnce() -> S,
    request: Request,
  ) -> Answer<S> {
    let answer = self.find_answer(source, request).await;
    self.count(match &answer {
      Answer::Kept { how, .. } => *how,
      _ => How::Pass,
    });
    answer
  }

  async fn find_answer<S: Source<Trouble = T>>(
    self: &Arc<Self>,
    source: impl FnOnce() -> S,
    request: Request,
  ) -> Answer<S> {
    let wish = request.wish();
    if wish.no_store {
      return Answer::Yourself;
    }
    let old = self.store.find(&request.key, &request.headers);
    let old = match old {
      None
        if self.disk.is_some()
          && (request.is_head || wish.only_if_cached || request.rules.parts.is_some()) =>
      {
        self.load(&request).await
      }
      old => old,
    };
    if let Some(entry) = &old {
      if entry.freshness.is_guess && may_be_personal(&request.headers) {
        return Answer::Yourself;
      }
      match entry.freshness.state(SystemTime::now(), &wish) {
        State::Fresh => return respond(&request, entry, How::Hit, None),
        State::Old {
          while_refresh: true,
          ..
        } => {
          if !request.is_head {
            self.refresh(source, &request, entry);
          }
          return respond(&request, entry, How::Updating, None);
        }
        State::Old { .. } => {}
      }
    }
    if wish.only_if_cached {
      return Answer::Nothing;
    }
    if request.is_head {
      return Answer::Yourself;
    }
    // If it was short enough the last time, there is one answer to renew.
    if let Some(size) = request.rules.parts.filter(|_| old.is_none()) {
      return Box::pin(self.in_parts(source(), request, size)).await;
    }
    if asks_to_check(&request.headers) {
      return Answer::Yourself;
    }
    match self.get(source(), &request, None, old).await {
      Got::Entry(entry, how, guard) => respond(&request, &entry, how, guard),
      Got::Passed(fetched) => Answer::Passed(fetched),
      Got::Yourself => Answer::Yourself,
      Got::Trouble(trouble) => Answer::Trouble(trouble),
    }
  }

  /// Reads an answer from disk into memory.
  async fn load(self: &Arc<Self>, request: &Request) -> Option<Arc<Entry>> {
    let disk = self.disk.clone()?;
    let born = self.store.now();
    let stored = self.store.find_on_disk(&request.key, &request.headers)?;
    let name = stored.name.clone();
    let read = spawn_blocking(move || disk.read(&stored, born))
      .await
      .ok()?;
    match read {
      Ok(entry) => {
        let entry = Arc::new(entry);
        self.store.put(Arc::clone(&entry)).then_some(entry)
      }
      Err(error) => {
        // Another answer may have taken its place while we read it.
        if error.kind() != std::io::ErrorKind::NotFound {
          DISK.error(&format!("cache {}: {name}: {error}", self.config.name));
        }
        self.remove(self.store.forget_file(&request.key, &name));
        None
      }
    }
  }

  /// Keeps an answer.
  fn keep(self: &Arc<Self>, entry: Entry) {
    let entry = Arc::new(entry);
    if !self.store.put(Arc::clone(&entry)) {
      return;
    }
    let (Some(disk), Some(body)) = (self.disk.clone(), entry.body.bytes()) else {
      return;
    };
    let cache = Arc::clone(self);
    spawn_blocking(move || {
      let Ok(_place) = cache.writes.try_acquire() else {
        // What is there is older than what is in memory.
        for name in cache.store.forget_files(&entry) {
          disk.remove(&name);
        }
        return;
      };
      match disk.write(&entry, &body) {
        Ok(None) => {}
        Ok(Some((name, size))) => {
          let stored = store::Stored {
            key: entry.key.clone(),
            vary: entry.vary.clone(),
            tags: entry.tags.clone(),
            name,
            size,
          };
          for name in cache.store.put_on_disk(stored, entry.born, false) {
            disk.remove(&name);
          }
        }
        Err(error) => DISK.error(&format!("cache {}: {error}", cache.config.name)),
      }
    });
  }
}

impl Request {
  fn wish(&self) -> Wish {
    if self.rules.obeys_clients {
      Wish::read(&self.headers)
    } else {
      Wish::default()
    }
  }
}

fn empty() -> Body {
  Empty::new().map_err(|never| match never {}).boxed_unsync()
}

/// The answer to one client. `guard` keeps the start of a body that is on its way.
fn respond<S: Source>(
  request: &Request,
  entry: &Arc<Entry>,
  how: How,
  guard: Option<Reader>,
) -> Answer<S> {
  let mut headers = entry.headers.clone();
  add_age(&mut headers, entry, how);
  let length = entry.length.or_else(|| {
    let bytes = entry.body.bytes()?;
    u64::try_from(bytes.len()).ok()
  });
  let mut status = entry.status;
  let mut pieces = length.map(|length| vec![Piece::Part(0..length)]);
  if let Some(length) = length {
    if status == StatusCode::OK {
      let (fitting, parts) =
        fit_to_request(&request.headers, &mut headers, length, fastrand::u64(..));
      status = fitting;
      pieces = Some(parts);
    } else if status != StatusCode::NO_CONTENT {
      headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    }
  }
  let body = if request.is_head {
    empty()
  } else {
    let Some(reader) = entry.body.read(pieces) else {
      return Answer::Yourself;
    };
    reader.map_err(Into::into).boxed_unsync()
  };
  drop(guard);
  let mut response = Response::new(body);
  *response.status_mut() = status;
  *response.headers_mut() = headers;
  Answer::Kept {
    response,
    names: entry.names.clone(),
    how,
  }
}

/// Says how old the answer is, unless it just came.
fn add_age(headers: &mut HeaderMap, entry: &Entry, how: How) {
  let age = entry.freshness.age(SystemTime::now());
  let is_new = matches!(how, How::Miss | How::Expired) && age < Duration::from_secs(1);
  if !is_new {
    headers.insert(header::AGE, HeaderValue::from(age.as_secs()));
  }
}

fn length(bytes: &Bytes) -> u64 {
  u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}
