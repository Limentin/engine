//! Which answers are there: in memory, and on disk.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use http::{HeaderMap, HeaderName, StatusCode, header};
use lru::LruCache;
use serde::{Deserialize, Serialize};

use crate::freshness::Freshness;
use crate::kept::Kept;

const SHARDS: usize = 64;
/// Answers for one key that differ by what the client sent. A client can make up as many as it
/// likes.
const MOST_VARIANTS: usize = 64;
/// What an entry takes besides its body and its headers, roughly. Measured with 9,000 answers of 100
/// bytes and 7 headers.
const OVERHEAD: usize = 1500;
/// The same for each header.
const OVERHEAD_OF_HEADER: usize = 120;
/// What an answer on disk may take in memory for its address and the like, in bytes, before it counts
/// as more than one. Otherwise a client could fill the memory with a few long addresses.
const ONE_ON_DISK: usize = 1024;
/// Purges that answers on their way are compared with.
const MOST_PURGES: usize = 1000;
/// Keys of answers that can't be kept, for each shard, and how long that is remembered.
const MOST_PASSING: usize = 1000;
const PASSING: Duration = Duration::from_secs(10);

/// What tells one answer from others: the address as the client sees it, and what else changes the
/// answer.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Key {
  /// Such as `https://example.com/a?b=c`.
  pub address: Arc<str>,
  pub more: Arc<str>,
}

/// The headers of the request that the server looked at, with their values.
pub type Vary = Vec<(HeaderName, Option<String>)>;

/// One answer.
#[derive(Clone, Debug)]
pub struct Entry {
  pub key: Key,
  pub vary: Vary,
  pub status: StatusCode,
  pub headers: HeaderMap,
  pub freshness: Freshness,
  pub tags: Vec<String>,
  /// What the server may call itself in a `Location`.
  pub names: Vec<String>,
  pub body: Arc<Kept>,
  /// Of the body, if the server said it.
  pub length: Option<u64>,
  /// When it was asked for, compared with purges.
  pub born: u64,
}

/// An answer on disk, without what is in its file.
#[derive(Clone, Debug)]
pub struct Stored {
  pub key: Key,
  pub vary: Vary,
  pub tags: Vec<String>,
  /// Of its file.
  pub name: String,
  pub size: u64,
}

impl Stored {
  /// How many answers it counts as in the list of them.
  fn weight(&self) -> u64 {
    let vary = self.vary.iter();
    let vary =
      vary.map(|(name, value)| name.as_str().len() + value.as_ref().map_or(0, String::len));
    let tags = self.tags.iter().map(String::len);
    let all = self.key.address.len() + self.key.more.len() + vary.chain(tags).sum::<usize>();
    1 + u64::try_from(all / ONE_ON_DISK).unwrap_or(u64::MAX - 1)
  }
}

/// What to throw away.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Purge {
  All,
  /// With its query, in all variants.
  Address(String),
  /// Every address that begins like this.
  Prefix(String),
  Tag(String),
}

impl Purge {
  fn hits(&self, key: &Key, tags: &[String]) -> bool {
    match self {
      Self::All => true,
      Self::Address(address) => *key.address == **address,
      Self::Prefix(prefix) => key.address.starts_with(prefix),
      Self::Tag(tag) => tags.contains(tag),
    }
  }
}

fn value(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
  let mut values = headers.get_all(name).iter().peekable();
  values.peek()?;
  let values = values.map(|value| String::from_utf8_lossy(value.as_bytes()));
  let values: Vec<String> = values.map(|value| value.trim().to_owned()).collect();
  Some(values.join(", "))
}

/// What an answer says about the request that it is for.
pub fn vary(answer: &HeaderMap, request: &HeaderMap) -> Vary {
  let lists = answer.get_all(header::VARY).iter();
  let lists = lists.filter_map(|list| list.to_str().ok());
  let names = lists.flat_map(|list| list.split(','));
  let names = names.filter_map(|name| name.trim().parse().ok());
  let mut names: Vec<HeaderName> = names.collect();
  // Two servers may write them in another order.
  names.sort_by(|one, other| one.as_str().cmp(other.as_str()));
  names.dedup();
  vary_for(names.iter(), request)
}

pub fn vary_for<'a>(names: impl Iterator<Item = &'a HeaderName>, request: &HeaderMap) -> Vary {
  let values = names.map(|name| (name.clone(), value(request, name)));
  values.collect()
}

pub fn fits(vary: &Vary, request: &HeaderMap) -> bool {
  let mut vary = vary.iter();
  vary.all(|(name, wanted)| value(request, name) == *wanted)
}

impl Entry {
  fn size(&self) -> u64 {
    let headers = self.headers.iter();
    let headers =
      headers.map(|(name, value)| name.as_str().len() + value.len() + OVERHEAD_OF_HEADER);
    // A client chooses these values, and each can be nearly as long as a whole head.
    let vary = self.vary.iter();
    let vary = vary.map(|(_, value)| value.as_ref().map_or(0, String::len) + OVERHEAD_OF_HEADER);
    let words = self.tags.iter().chain(&self.names).map(String::len);
    let more = self.key.address.len() + self.key.more.len() + OVERHEAD;
    let more = more + vary.sum::<usize>() + words.sum::<usize>();
    let more = u64::try_from(headers.sum::<usize>() + more).unwrap_or(u64::MAX);
    let body = self.body.bytes().map_or(0, |bytes| bytes.len());
    more.saturating_add(u64::try_from(body).unwrap_or(u64::MAX))
  }
}

/// The answers for one key.
struct Group<T> {
  /// When somebody last asked for one of them.
  used: u64,
  variants: Vec<Arc<T>>,
}

impl<T> Default for Group<T> {
  fn default() -> Self {
    Self {
      used: 0,
      variants: Vec::new(),
    }
  }
}

struct Shard {
  memory: LruCache<Key, Group<Entry>>,
  disk: LruCache<Key, Group<Stored>>,
  /// How many keys an address has, in both.
  addresses: HashMap<Arc<str>, usize>,
  /// Only the hashes of the keys, which clients can make as long as they like. Two with the same one
  /// do no harm: then somebody asks the server themselves.
  passing: LruCache<u64, Instant>,
}

impl Shard {
  fn new() -> Self {
    Self {
      memory: LruCache::unbounded(),
      disk: LruCache::unbounded(),
      addresses: HashMap::new(),
      passing: LruCache::unbounded(),
    }
  }

  fn add_address(&mut self, address: &Arc<str>) {
    *self.addresses.entry(Arc::clone(address)).or_default() += 1;
  }

  fn drop_address(&mut self, address: &Arc<str>) {
    if let Some(count) = self.addresses.get_mut(address) {
      *count -= 1;
      if *count == 0 {
        self.addresses.remove(address);
      }
    }
  }
}

pub struct Store {
  shards: Vec<Mutex<Shard>>,
  hasher: RandomState,
  most_memory: u64,
  most_disk: u64,
  /// How many answers may be there.
  most_on_disk: u64,
  pub memory: AtomicU64,
  pub disk: AtomicU64,
  pub entries: AtomicUsize,
  pub entries_on_disk: AtomicUsize,
  /// The same, but long ones count as several.
  weight_on_disk: AtomicU64,
  clock: AtomicU64,
  purges: Mutex<VecDeque<(u64, Purge)>>,
}

impl Store {
  pub fn new(most_memory: u64, most_disk: u64, most_on_disk: u64) -> Self {
    Self {
      shards: (0..SHARDS).map(|_| Mutex::new(Shard::new())).collect(),
      hasher: RandomState::new(),
      most_memory,
      most_disk,
      most_on_disk,
      memory: AtomicU64::new(0),
      disk: AtomicU64::new(0),
      entries: AtomicUsize::new(0),
      entries_on_disk: AtomicUsize::new(0),
      weight_on_disk: AtomicU64::new(0),
      clock: AtomicU64::new(1),
      purges: Mutex::new(VecDeque::new()),
    }
  }

  /// All keys of an address are in the same shard.
  fn shard(&self, address: &str) -> Option<MutexGuard<'_, Shard>> {
    let hash = usize::try_from(self.hasher.hash_one(address) % SHARDS as u64).unwrap_or(0);
    self.shards.get(hash).map(lock)
  }

  /// A moment, to compare with purges.
  pub fn now(&self) -> u64 {
    self.clock.fetch_add(1, Ordering::Relaxed)
  }

  /// The newest answer for a request like this.
  pub fn find(&self, key: &Key, request: &HeaderMap) -> Option<Arc<Entry>> {
    let mut shard = self.shard(&key.address)?;
    let group = shard.memory.get_mut(key)?;
    group.used = self.now();
    let variants = group.variants.iter().rev();
    let mut fitting = variants.filter(|entry| fits(&entry.vary, request));
    fitting.next().cloned()
  }

  pub fn find_on_disk(&self, key: &Key, request: &HeaderMap) -> Option<Arc<Stored>> {
    let mut shard = self.shard(&key.address)?;
    let group = shard.disk.get_mut(key)?;
    group.used = self.now();
    let variants = group.variants.iter().rev();
    let mut fitting = variants.filter(|stored| fits(&stored.vary, request));
    fitting.next().cloned()
  }

  /// Whether somebody threw away meanwhile what was asked for at this moment.
  fn is_purged(&self, born: u64, key: &Key, tags: &[String]) -> bool {
    let purges = lock(&self.purges);
    let mut later = purges.iter().filter(|(when, _)| *when > born);
    // Those that were forgotten may have been later too.
    let forgotten = purges.len() == MOST_PURGES;
    let forgotten = forgotten && purges.front().is_some_and(|(first, _)| *first > born);
    forgotten || later.any(|(_, purge)| purge.hits(key, tags))
  }

  /// Takes the place of what fits the same requests. `false` if it was purged on its way.
  pub fn put(&self, entry: Arc<Entry>) -> bool {
    if self.is_purged(entry.born, &entry.key, &entry.tags) {
      return false;
    }
    let size = entry.size();
    if let Some(mut shard) = self.shard(&entry.key.address) {
      let shard = &mut *shard;
      if !shard.memory.contains(&entry.key) {
        shard.memory.put(entry.key.clone(), Group::default());
        shard.add_address(&entry.key.address);
      }
      if let Some(Group { used, variants }) = shard.memory.get_mut(&entry.key) {
        *used = self.now();
        let old = variants.extract_if(.., |old| old.vary == entry.vary);
        let mut gone: Vec<Arc<Entry>> = old.collect();
        if variants.len() == MOST_VARIANTS {
          gone.push(variants.remove(0));
        }
        variants.push(entry);
        self.memory.fetch_add(size, Ordering::Relaxed);
        self.entries.fetch_add(1, Ordering::Relaxed);
        self.count_out(&gone);
      }
    }
    self.make_room();
    true
  }

  fn count_out(&self, gone: &[Arc<Entry>]) {
    let size = gone.iter().map(|entry| entry.size()).sum();
    self.memory.fetch_sub(size, Ordering::Relaxed);
    self.entries.fetch_sub(gone.len(), Ordering::Relaxed);
  }

  /// The part of the store with the group that nobody asked for the longest time.
  fn oldest(&self, used: impl Fn(&Shard) -> Option<u64>) -> Option<MutexGuard<'_, Shard>> {
    let shards = self.shards.iter();
    let ages = shards.filter_map(|shard| Some((used(&lock(shard))?, shard)));
    ages
      .min_by_key(|(used, _)| *used)
      .map(|(_, shard)| lock(shard))
  }

  fn make_room(&self) {
    while self.memory.load(Ordering::Relaxed) > self.most_memory {
      let oldest = self.oldest(|shard| Some(shard.memory.peek_lru()?.1.used));
      let Some(mut shard) = oldest else {
        return;
      };
      if let Some((key, gone)) = shard.memory.pop_lru() {
        shard.drop_address(&key.address);
        self.count_out(&gone.variants);
      }
    }
  }

  /// The same for the disk. Returns the names of files that nobody needs any more. One that was
  /// `found` there only counts if there is none for the same requests.
  pub fn put_on_disk(&self, stored: Stored, born: u64, found: bool) -> Vec<String> {
    if self.is_purged(born, &stored.key, &stored.tags) {
      return vec![stored.name];
    }
    let mut gone: Vec<Arc<Stored>> = Vec::new();
    let mut name = String::new();
    if let Some(mut shard) = self.shard(&stored.key.address) {
      let shard = &mut *shard;
      let others = shard.disk.peek(&stored.key).into_iter();
      let mut others = others.flat_map(|group| &group.variants);
      if found && let Some(other) = others.find(|other| other.vary == stored.vary) {
        // It may have been written and found at the same time.
        let is_same = other.name == stored.name;
        return if is_same {
          Vec::new()
        } else {
          vec![stored.name]
        };
      }
      if !shard.disk.contains(&stored.key) {
        shard.disk.put(stored.key.clone(), Group::default());
        shard.add_address(&stored.key.address);
      }
      if let Some(Group { used, variants }) = shard.disk.get_mut(&stored.key) {
        *used = self.now();
        gone.extend(variants.extract_if(.., |old| old.vary == stored.vary));
        if variants.len() == MOST_VARIANTS {
          gone.push(variants.remove(0));
        }
        name = stored.name.clone();
        self.disk.fetch_add(stored.size, Ordering::Relaxed);
        self.entries_on_disk.fetch_add(1, Ordering::Relaxed);
        let weight = stored.weight();
        self.weight_on_disk.fetch_add(weight, Ordering::Relaxed);
        variants.push(Arc::new(stored));
      }
    }
    let mut names = self.count_out_of_disk(&gone);
    names.retain(|gone| *gone != name);
    while self.is_disk_full() {
      let oldest = self.oldest(|shard| Some(shard.disk.peek_lru()?.1.used));
      let Some(mut shard) = oldest else {
        break;
      };
      if let Some((key, gone)) = shard.disk.pop_lru() {
        shard.drop_address(&key.address);
        names.extend(self.count_out_of_disk(&gone.variants));
      }
    }
    names
  }

  fn is_disk_full(&self) -> bool {
    self.disk.load(Ordering::Relaxed) > self.most_disk
      || self.weight_on_disk.load(Ordering::Relaxed) > self.most_on_disk
  }

  fn count_out_of_disk(&self, gone: &[Arc<Stored>]) -> Vec<String> {
    let size = gone.iter().map(|stored| stored.size).sum();
    self.disk.fetch_sub(size, Ordering::Relaxed);
    let weight = gone.iter().map(|stored| stored.weight()).sum();
    self.weight_on_disk.fetch_sub(weight, Ordering::Relaxed);
    self
      .entries_on_disk
      .fetch_sub(gone.len(), Ordering::Relaxed);
    gone.iter().map(|stored| stored.name.clone()).collect()
  }

  /// While an answer is on its way, a purge of its address counts.
  pub fn begin_flight(&self, address: &Arc<str>) {
    if let Some(mut shard) = self.shard(address) {
      shard.add_address(address);
    }
  }

  pub fn end_flight(&self, address: &Arc<str>) {
    if let Some(mut shard) = self.shard(address) {
      shard.drop_address(address);
    }
  }

  /// Throws away a file that can't be read.
  pub fn forget_file(&self, key: &Key, name: &str) -> Vec<String> {
    self.forget_on_disk(key, |stored| stored.name == name)
  }

  /// Throws away the file of an answer, because there is a newer one.
  pub fn forget_files(&self, entry: &Entry) -> Vec<String> {
    self.forget_on_disk(&entry.key, |stored| stored.vary == entry.vary)
  }

  fn forget_on_disk(&self, key: &Key, hits: impl Fn(&Stored) -> bool) -> Vec<String> {
    let Some(mut shard) = self.shard(&key.address) else {
      return Vec::new();
    };
    let Some(Group { variants, .. }) = shard.disk.get_mut(key) else {
      return Vec::new();
    };
    let gone: Vec<Arc<Stored>> = variants.extract_if(.., |one| hits(one)).collect();
    if variants.is_empty() {
      shard.disk.pop(key);
      shard.drop_address(&key.address);
    }
    self.count_out_of_disk(&gone)
  }

  /// Throws away this one answer, because the server has another one that can't be kept.
  pub fn forget(&self, entry: &Entry) -> Vec<String> {
    let Some(mut shard) = self.shard(&entry.key.address) else {
      return Vec::new();
    };
    let of_its_key = |key: &Key, _: &[String]| *key == entry.key;
    let (_, files) = self.sweep(&mut shard, of_its_key, |vary| *vary == entry.vary);
    files
  }

  /// Returns how many answers it was, and the names of files that nobody needs any more. It looks
  /// at everything, but holds up others only for a small part of that time.
  pub fn purge(&self, purge: &Purge) -> (usize, Vec<String>) {
    if let Purge::Address(address) = purge {
      // Most requests that change something are for an address that nobody has asked for.
      let shard = self.shard(address);
      if !shard.is_some_and(|shard| shard.addresses.contains_key(address.as_str())) {
        return (0, Vec::new());
      }
    }
    {
      let mut purges = lock(&self.purges);
      if purges.len() == MOST_PURGES {
        purges.pop_front();
      }
      purges.push_back((self.now(), purge.clone()));
    }
    let hits = |key: &Key, tags: &[String]| purge.hits(key, tags);
    if let Purge::Address(address) = purge {
      let shard = self.shard(address);
      return shard.map_or_else(Default::default, |mut shard| {
        self.sweep(&mut shard, hits, |_| true)
      });
    }
    let mut count = 0;
    let mut names = Vec::new();
    for shard in &self.shards {
      let (gone, files) = self.sweep(&mut lock(shard), hits, |_| true);
      count += gone;
      names.extend(files);
    }
    (count, names)
  }

  /// Returns the same as `purge`. An answer in memory and on disk is one.
  fn sweep(
    &self,
    shard: &mut Shard,
    hits: impl Fn(&Key, &[String]) -> bool,
    fits: impl Fn(&Vary) -> bool,
  ) -> (usize, Vec<String>) {
    let mut count = 0;
    let mut names = Vec::new();
    let mut empty = Vec::new();
    for (key, Group { variants, .. }) in shard.disk.iter_mut() {
      let gone = variants.extract_if(.., |one| hits(key, &one.tags) && fits(&one.vary));
      let gone: Vec<_> = gone.collect();
      let in_memory = shard.memory.peek(key).map(|group| &group.variants);
      let goes_there_too = |one: &&Arc<Stored>| {
        let mut others = in_memory.into_iter().flatten();
        others.any(|other| other.vary == one.vary && hits(key, &other.tags))
      };
      count += gone.len() - gone.iter().filter(goes_there_too).count();
      names.extend(self.count_out_of_disk(&gone));
      if variants.is_empty() {
        empty.push(key.clone());
      }
    }
    for key in empty.drain(..) {
      shard.disk.pop(&key);
      shard.drop_address(&key.address);
    }
    for (key, Group { variants, .. }) in shard.memory.iter_mut() {
      let gone = variants.extract_if(.., |one| hits(key, &one.tags) && fits(&one.vary));
      let gone: Vec<_> = gone.collect();
      count += gone.len();
      self.count_out(&gone);
      if variants.is_empty() {
        empty.push(key.clone());
      }
    }
    for key in empty {
      shard.memory.pop(&key);
      shard.drop_address(&key.address);
    }
    (count, names)
  }

  /// Whether the answer for a key could not be kept a moment ago. Then nobody waits for another
  /// client's answer.
  pub fn is_passing(&self, key: &Key) -> bool {
    let Some(mut shard) = self.shard(&key.address) else {
      return false;
    };
    let since = shard.passing.get(&self.hasher.hash_one(key)).copied();
    since.is_some_and(|since| since.elapsed() < PASSING)
  }

  pub fn let_pass(&self, key: &Key) {
    if let Some(mut shard) = self.shard(&key.address) {
      shard.passing.put(self.hasher.hash_one(key), Instant::now());
      if shard.passing.len() > MOST_PASSING {
        shard.passing.pop_lru();
      }
    }
  }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
  use std::time::SystemTime;

  use bytes::Bytes;
  use http::HeaderValue;

  use super::*;

  fn key(address: &str) -> Key {
    Key {
      address: address.into(),
      more: "".into(),
    }
  }

  fn entry(store: &Store, address: &str, language: Option<&str>, tag: &str) -> Arc<Entry> {
    let language = language.map(|language| (header::ACCEPT_LANGUAGE, Some(language.to_owned())));
    Arc::new(Entry {
      key: key(address),
      vary: language.into_iter().collect(),
      status: StatusCode::OK,
      headers: HeaderMap::new(),
      freshness: Freshness {
        received: SystemTime::now(),
        age: Duration::ZERO,
        lifetime: Duration::ZERO,
        on_error: Duration::ZERO,
        while_refresh: Duration::ZERO,
        always_asks: false,
        strict: false,
        is_guess: false,
      },
      tags: vec![tag.to_owned()],
      names: Vec::new(),
      body: Arc::new(Kept::whole(Bytes::from(vec![0; 1000]))),
      length: None,
      born: store.now(),
    })
  }

  fn stored(address: &str, name: &str) -> Stored {
    Stored {
      key: key(address),
      vary: Vary::new(),
      tags: Vec::new(),
      name: name.to_owned(),
      size: 1000,
    }
  }

  fn speaks(language: &'static str) -> HeaderMap {
    let value = HeaderValue::from_static(language);
    HeaderMap::from_iter([(header::ACCEPT_LANGUAGE, value)])
  }

  #[test]
  fn each_variant_has_its_place() {
    let store = Store::new(1 << 20, 0, 1000);
    store.put(entry(&store, "a", Some("fr"), "1"));
    store.put(entry(&store, "a", Some("en"), "2"));
    store.put(entry(&store, "a", Some("fr"), "3"));
    let tag = |request: &HeaderMap| Some(store.find(&key("a"), request)?.tags.concat());
    assert_eq!(tag(&speaks("fr")).as_deref(), Some("3"));
    assert_eq!(tag(&speaks("en")).as_deref(), Some("2"));
    assert_eq!(tag(&speaks("de")), None);
    assert_eq!(tag(&HeaderMap::new()), None);
    assert_eq!(store.entries.load(Ordering::Relaxed), 2);
    for number in 0..100 {
      store.put(entry(&store, "a", Some(&number.to_string()), "x"));
    }
    assert_eq!(store.entries.load(Ordering::Relaxed), MOST_VARIANTS);
  }

  #[test]
  fn what_nobody_asks_for_makes_room() {
    let store = Store::new(200_000, 0, 1000);
    for number in 0..10_000 {
      store.put(entry(&store, &number.to_string(), None, ""));
    }
    let entries = store.entries.load(Ordering::Relaxed);
    assert!((60..120).contains(&entries), "{entries}");
    assert!(store.memory.load(Ordering::Relaxed) <= 200_000);
    let is_there = |address: &str| store.find(&key(address), &HeaderMap::new()).is_some();
    assert!(is_there("9999") && is_there("9950") && !is_there("9000"));
    // Whatever somebody asks for stays.
    let kept = 10_000 - entries;
    for number in 0..entries {
      assert!(is_there(&kept.to_string()));
      store.put(entry(&store, &format!("new {number}"), None, ""));
    }
    let addresses: usize = store
      .shards
      .iter()
      .map(|one| lock(one).addresses.len())
      .sum();
    assert_eq!(addresses, entries);
    store.purge(&Purge::All);
    assert_eq!(store.memory.load(Ordering::Relaxed), 0);
    assert_eq!(store.entries.load(Ordering::Relaxed), 0);
  }

  #[test]
  fn purges_by_address_prefix_and_tag() {
    let there = |purge: Purge| {
      let store = Store::new(1 << 20, 1 << 20, 1000);
      store.put(entry(&store, "https://a/x", None, "red"));
      store.put(entry(&store, "https://a/x?1", None, "blue"));
      store.put(entry(&store, "https://b/x", Some("fr"), "red"));
      store.put_on_disk(stored("https://a/x", "file"), store.now(), false);
      let (count, files) = store.purge(&purge);
      (count, files.len(), store.entries.load(Ordering::Relaxed))
    };
    assert_eq!(there(Purge::Address("https://a/x".into())), (1, 1, 2));
    assert_eq!(there(Purge::Address("https://a/".into())), (0, 0, 3));
    assert_eq!(there(Purge::Prefix("https://a/".into())), (2, 1, 1));
    assert_eq!(there(Purge::Tag("red".into())), (2, 0, 1));
    assert_eq!(there(Purge::All), (3, 1, 0));
  }

  #[test]
  fn an_answer_that_was_on_its_way_during_a_purge_is_not_kept() {
    let store = Store::new(1 << 20, 1 << 20, 1000);
    let old = entry(&store, "a", None, "red");
    let other = entry(&store, "b", None, "blue");
    store.purge(&Purge::Tag("red".into()));
    assert!(!store.put(Arc::clone(&old)));
    assert!(store.put(other));
    assert!(store.put(entry(&store, "a", None, "red")));
    let files = store.put_on_disk(
      Stored {
        tags: vec!["red".into()],
        ..stored("a", "file")
      },
      old.born,
      false,
    );
    assert_eq!(files, ["file"]);
    for _ in 0..MOST_PURGES {
      store.purge(&Purge::Tag("green".into()));
    }
    // The one that would tell is forgotten.
    assert!(!store.put(old));
  }

  #[test]
  fn the_disk_has_a_limit_too() {
    let store = Store::new(0, 10_000, 1000);
    let mut gone = 0;
    for number in 0..100 {
      let stored = stored(&number.to_string(), &number.to_string());
      gone += store.put_on_disk(stored, store.now(), false).len();
    }
    assert_eq!((gone, store.disk.load(Ordering::Relaxed)), (90, 10_000));
    let files = store.put_on_disk(stored("99", "new"), store.now(), false);
    assert_eq!(files, ["99"]);
    let files = store.put_on_disk(stored("99", "old"), store.now(), true);
    assert_eq!(files, ["old"]);
    let files = store.put_on_disk(stored("99", "new"), store.now(), true);
    assert!(files.is_empty());
  }

  #[test]
  fn the_list_of_the_disk_has_a_limit_of_its_own() {
    let store = Store::new(0, u64::MAX, 100);
    let put = |address: &str| {
      let gone = store.put_on_disk(stored(address, address), store.now(), false);
      let weight = store.weight_on_disk.load(Ordering::Relaxed);
      assert!(weight <= 100, "{weight}");
      gone
    };
    for number in 0..100 {
      assert!(put(&number.to_string()).is_empty(), "{number}");
    }
    // Somebody still wants the first one, so the second one goes.
    let first = store.find_on_disk(&key("0"), &HeaderMap::new());
    assert!(first.is_some());
    assert_eq!(put("100"), ["1"]);
    assert_eq!(store.entries_on_disk.load(Ordering::Relaxed), 100);
    // One with 20 KB takes the place of many.
    assert_eq!(put(&"x".repeat(20 * 1024)).len(), 21);
    // One that is longer than everything together isn't kept.
    let long = "y".repeat(200 * 1024);
    assert!(put(&long).contains(&long));
    store.purge(&Purge::All);
    put("a");
    store.purge(&Purge::All);
    assert_eq!(store.weight_on_disk.load(Ordering::Relaxed), 0);
  }

  /// A client chooses these values, and they are kept with each answer.
  #[test]
  fn what_a_client_sent_counts_as_memory() {
    let store = Store::new(1 << 20, 0, 1000);
    for number in 0..100 {
      let language = format!("{number}{}", "x".repeat(50_000));
      store.put(entry(&store, &number.to_string(), Some(&language), "1"));
    }
    let kept = store.entries.load(Ordering::Relaxed);
    assert!(kept <= 20, "{kept} answers with 50 KB each in 1 MiB");
  }

  /// Or a client could fill the memory with long addresses whose answers nobody may keep.
  #[test]
  fn long_addresses_that_pass_are_not_held() {
    let store = Store::new(1 << 20, 0, 1000);
    let long = key(&"x".repeat(50_000));
    store.let_pass(&long);
    assert!(store.is_passing(&long));
    assert!(!store.is_passing(&key("x")));
    let more = Key {
      more: "gzip".into(),
      ..long.clone()
    };
    assert!(!store.is_passing(&more));
    assert_eq!(Arc::strong_count(&long.address), 2);
  }
}
