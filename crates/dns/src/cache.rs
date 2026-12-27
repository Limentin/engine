//! Answers of DNS servers, kept as long as they say. Many who ask the same at once lead to one
//! question.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use domain::base::Rtype;
use domain::base::iana::Rcode;
use limentin_config::DnsCache;
use tokio::sync::watch;

use crate::answer::Reply;
use crate::question::{Asked, HEAD};

/// So that processors seldom wait for each other.
const SHARDS: usize = 16;
/// What an entry takes besides its bytes, about.
const OVERHEAD: usize = 200;
/// Longer ones are rare, and would push out many others.
const LARGEST: usize = 16 * 1024;
/// Questions to servers at the same time.
const MOST_OPEN: usize = 10_000;
/// How long a server that can't answer is left alone about it (RFC 9520).
const FAILED: Duration = Duration::from_secs(5);
/// How long others may keep an answer that is too old (RFC 8767).
const STALE_SECONDS: u32 = 30;
/// Before it ends, the last tenth of the life of an answer is time to get a new one.
const TENTH: u32 = 10;

/// The name, the kind of record, and whether signatures are wanted or checked.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Key(Box<[u8]>);

impl Key {
  pub fn of(asked: &Asked) -> Self {
    let mut key = asked.key.clone();
    key.extend(asked.rtype.to_int().to_be_bytes());
    key.push(u8::from(asked.wants_signatures()) | u8::from(asked.no_checks) << 1);
    Self(key.into())
  }
}

/// One answer, for everybody.
#[derive(Debug)]
pub struct Kept {
  bytes: Vec<u8>,
  /// Where in the bytes it says how long a record lives.
  places: Vec<usize>,
  pub code: Rcode,
  born: Instant,
  lives: Duration,
  /// Its age in milliseconds when somebody last tried to get a new one and couldn't.
  failed: AtomicU64,
}

impl Kept {
  /// `None` if it can't be written.
  pub fn new(reply: &Reply<'_>, asked: &Asked, config: &DnsCache, now: Instant) -> Option<Self> {
    let mut bytes = reply.build(asked)?;
    let seconds = |time: Duration| u32::try_from(time.as_secs()).unwrap_or(u32::MAX);
    let (least, most) = (seconds(config.least), seconds(config.most));
    let places = ttl_places(&bytes)?;
    for place in &places {
      let field = bytes.get_mut(*place..)?.first_chunk_mut::<4>()?;
      // A number with the highest bit set means 0 (RFC 2181).
      let written = u32::from_be_bytes(*field);
      let written = if written >> 31 == 1 { 0 } else { written };
      *field = written.clamp(least, most).to_be_bytes();
    }
    let lives = match reply.code {
      Rcode::NOERROR | Rcode::NXDOMAIN => {
        let said = lives(reply).map(|life| life.clamp(least, most));
        Duration::from_secs(u64::from(said.unwrap_or(0)))
      }
      _ => FAILED,
    };
    Some(Self {
      places,
      code: reply.code,
      born: now,
      lives,
      bytes,
      failed: AtomicU64::new(0),
    })
  }

  fn age(&self, now: Instant) -> u64 {
    let age = now.saturating_duration_since(self.born).as_millis();
    u64::try_from(age).unwrap_or(u64::MAX)
  }

  /// No server had a new one.
  pub fn has_failed(&self, now: Instant) {
    self.failed.store(self.age(now), Ordering::Relaxed);
  }

  /// Whether that was only a moment ago, so that nobody has to wait for the same again.
  pub fn is_left_alone(&self, now: Instant) -> bool {
    let failed = self.failed.load(Ordering::Relaxed);
    failed > 0 && u128::from(self.age(now).saturating_sub(failed)) < FAILED.as_millis()
  }

  /// With the time that is left for each record.
  pub fn bytes(&self, now: Instant) -> Vec<u8> {
    let age = now.saturating_duration_since(self.born);
    let is_old = age >= self.lives && !self.lives.is_zero();
    let age = u32::try_from(age.as_secs()).unwrap_or(u32::MAX);
    let mut bytes = self.bytes.clone();
    for place in &self.places {
      let field = bytes.get_mut(*place..).and_then(<[u8]>::first_chunk_mut);
      if let Some(field) = field {
        let left = match is_old {
          true => STALE_SECONDS,
          false => u32::from_be_bytes(*field).saturating_sub(age),
        };
        *field = left.to_be_bytes();
      }
    }
    bytes
  }

  pub fn is_good(&self) -> bool {
    matches!(self.code, Rcode::NOERROR | Rcode::NXDOMAIN)
  }
}

/// How long a whole answer lives: as its first record, or as long as the zone says for "there is
/// nothing" (RFC 2308).
fn lives(reply: &Reply<'_>) -> Option<u32> {
  if reply.code == Rcode::NOERROR
    && let Some(least) = reply.answers.iter().map(|line| line.seconds).min()
  {
    return Some(least);
  }
  let mut lines = reply.authority.iter();
  let soa = lines.find(|line| line.rtype == Rtype::SOA)?;
  let nothing = soa
    .data
    .last_chunk()
    .map(|bytes| u32::from_be_bytes(*bytes))?;
  Some(soa.seconds.min(nothing))
}

fn ttl_places(bytes: &[u8]) -> Option<Vec<usize>> {
  let number = |place: usize| {
    let bytes = bytes.get(place..)?.first_chunk::<2>()?;
    Some(usize::from(u16::from_be_bytes(*bytes)))
  };
  // Every step goes forward, so this ends.
  let after_name = |mut place: usize| loop {
    match *bytes.get(place)? {
      0 => return Some(place + 1),
      length if length >= 0xc0 => return Some(place + 2),
      length => place += usize::from(length) + 1,
    }
  };
  let records = number(6)? + number(8)? + number(10)?;
  let mut place = after_name(HEAD)? + 4;
  let mut places = Vec::with_capacity(records);
  for _ in 0..records {
    let fields = after_name(place)?;
    places.push(fields + 4);
    place = fields + 10 + number(fields + 8)?;
  }
  (place == bytes.len()).then_some(places)
}

pub enum Look {
  /// `true` if somebody should ask again soon.
  Fresh(Arc<Kept>, bool),
  /// Better than nothing, if no server answers.
  Old(Arc<Kept>),
  Nothing,
}

/// Answers move to the young half when somebody wants them. When it is full, it becomes the old
/// half, and what was in that and was never wanted is gone.
#[derive(Default)]
struct Shard {
  young: HashMap<Key, Arc<Kept>>,
  old: HashMap<Key, Arc<Kept>>,
  /// In the young half.
  bytes: usize,
  bytes_of_old: usize,
}

fn weight(key: &Key, kept: &Kept) -> usize {
  key.0.len() + kept.bytes.len() + kept.places.len() * 8 + OVERHEAD
}

impl Shard {
  fn put(&mut self, key: Key, kept: Arc<Kept>, most: usize) {
    let new = weight(&key, &kept);
    if self.bytes + new > most / 2 {
      self.old = std::mem::take(&mut self.young);
      self.bytes_of_old = std::mem::take(&mut self.bytes);
    }
    self.bytes += new;
    if let Some(before) = self.young.insert(key.clone(), kept) {
      self.bytes = self.bytes.saturating_sub(weight(&key, &before));
    }
  }
}

/// What came of a question.
#[derive(Clone, Debug)]
pub enum Outcome {
  Answer {
    kept: Arc<Kept>,
    server: Arc<str>,
  },
  /// No server gave an answer.
  Nothing,
}

type Open = HashMap<Key, watch::Receiver<Option<Outcome>>>;

pub struct Cache {
  pub config: DnsCache,
  hasher: RandomState,
  shards: [Mutex<Shard>; SHARDS],
  open: Mutex<Open>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Cache {
  pub fn new(config: DnsCache) -> Self {
    Self {
      config,
      hasher: RandomState::new(),
      shards: Default::default(),
      open: Mutex::default(),
    }
  }

  fn shard(&self, key: &Key) -> Option<MutexGuard<'_, Shard>> {
    let number = self.hasher.hash_one(key) % 16;
    self.shards.get(usize::try_from(number).ok()?).map(lock)
  }

  pub fn look(&self, key: &Key, now: Instant) -> Look {
    let Some(mut shard) = self.shard(key) else {
      return Look::Nothing;
    };
    let kept = match shard.young.get(key) {
      Some(kept) => Arc::clone(kept),
      None => {
        let Some(kept) = shard.old.remove(key) else {
          return Look::Nothing;
        };
        shard.bytes_of_old = shard.bytes_of_old.saturating_sub(weight(key, &kept));
        let most = self.config.memory / SHARDS;
        shard.put(key.clone(), Arc::clone(&kept), most);
        kept
      }
    };
    let age = now.saturating_duration_since(kept.born);
    if age < kept.lives {
      let is_ending = kept.is_good() && age > kept.lives - kept.lives / TENTH;
      Look::Fresh(kept, is_ending)
    } else if kept.is_good() && age < kept.lives + self.config.stale {
      Look::Old(kept)
    } else {
      Look::Nothing
    }
  }

  fn put(&self, key: Key, kept: &Arc<Kept>) {
    if kept.lives.is_zero() || kept.bytes.len() > LARGEST {
      return;
    }
    let most = self.config.memory / SHARDS;
    if weight(&key, kept) <= most / 2
      && let Some(mut shard) = self.shard(&key)
    {
      shard.put(key, Arc::clone(kept), most);
    }
  }

  /// Waits for what somebody else already asks, or gives the task to ask to the caller. `None`
  /// when too much is under way.
  pub fn join(self: &Arc<Self>, key: &Key) -> Option<(Waiting, Option<Asking>)> {
    let mut open = lock(&self.open);
    if let Some(receiver) = open.get(key) {
      return Some((Waiting(receiver.clone()), None));
    }
    if open.len() >= MOST_OPEN {
      return None;
    }
    let (sender, receiver) = watch::channel(None);
    open.insert(key.clone(), receiver.clone());
    let asking = Asking {
      cache: Arc::clone(self),
      key: key.clone(),
      sender,
    };
    Some((Waiting(receiver), Some(asking)))
  }

  /// How many answers there are, and what they take.
  pub fn size(&self) -> (usize, usize) {
    let shards = self.shards.iter().map(|shard| {
      let shard = lock(shard);
      let entries = shard.young.len() + shard.old.len();
      (entries, shard.bytes + shard.bytes_of_old)
    });
    shards.fold((0, 0), |sum, one| (sum.0 + one.0, sum.1 + one.1))
  }
}

pub struct Waiting(watch::Receiver<Option<Outcome>>);

impl Waiting {
  pub async fn outcome(mut self) -> Outcome {
    let done = self.0.wait_for(Option::is_some).await;
    // An error means that whoever asked is gone without a word.
    let done = done.ok().and_then(|outcome| outcome.clone());
    done.unwrap_or(Outcome::Nothing)
  }
}

/// The task to ask a server. All others wait until it is done or dropped.
pub struct Asking {
  cache: Arc<Cache>,
  key: Key,
  sender: watch::Sender<Option<Outcome>>,
}

impl Asking {
  pub fn done(self, outcome: Outcome) {
    // An error must not push out a good answer that is only old.
    if let Outcome::Answer { kept, .. } = &outcome
      && (kept.is_good() || matches!(self.cache.look(&self.key, kept.born), Look::Nothing))
    {
      self.cache.put(self.key.clone(), kept);
    }
    self.sender.send_replace(Some(outcome));
  }
}

impl Drop for Asking {
  fn drop(&mut self) {
    lock(&self.cache.open).remove(&self.key);
  }
}

#[cfg(test)]
mod tests {
  use domain::base::Message;

  use super::*;
  use crate::answer::{Finish, ask, finish, only, read_answer};
  use crate::question::tests::asked;

  fn config() -> DnsCache {
    DnsCache {
      memory: 16 * 4096,
      least: Duration::ZERO,
      most: Duration::from_secs(1000),
      stale: Duration::from_secs(100),
    }
  }

  /// What a server says, with these records in the format of a zone file.
  fn answer(name: &str, code: Rcode, records: &[(&str, Rtype, u32, Vec<u8>)]) -> Kept {
    let asked = asked(name, Rtype::A);
    let mut reply = Reply::new(code);
    for (owner, rtype, seconds, data) in records {
      let line = crate::answer::Line {
        owner: crate::question::tests::asked(owner, Rtype::A).key.into(),
        rtype: *rtype,
        seconds: *seconds,
        data: data.clone().into(),
      };
      match *rtype {
        Rtype::SOA => reply.authority.push(line),
        _ => reply.answers.push(line),
      }
    }
    Kept::new(&reply, &asked, &config(), Instant::now()).expect("an answer")
  }

  fn seconds(bytes: &[u8]) -> Vec<u32> {
    let message = Message::from_slice(bytes).expect("a message");
    let records = message.iter().map(|record| record.expect("a record").0);
    records.map(|record| record.ttl().as_secs()).collect()
  }

  fn soa(seconds: u32) -> Vec<u8> {
    let mut data = vec![0, 0];
    data.extend([0; 16]);
    data.extend(seconds.to_be_bytes());
    data
  }

  #[test]
  fn an_answer_lives_as_long_as_it_says() {
    let cache = Cache::new(config());
    let question = asked("www.example.com", Rtype::A);
    let key = Key::of(&question);
    let now = Instant::now();
    let kept = answer(
      "www.example.com",
      Rcode::NOERROR,
      &[
        (
          "www.example.com",
          Rtype::CNAME,
          5000,
          b"\x03web\x00".to_vec(),
        ),
        ("web", Rtype::A, 60, vec![10, 0, 0, 1]),
      ],
    );
    cache.put(key.clone(), &Arc::new(kept));
    let at = |seconds| cache.look(&key, now + Duration::from_secs(seconds));
    let Look::Fresh(kept, false) = at(20) else {
      panic!("not fresh");
    };
    let left = seconds(&kept.bytes(kept.born + Duration::from_secs(20)));
    assert_eq!(left, [980, 40], "at most 1000 at the start");
    assert!(matches!(at(58), Look::Fresh(_, true)), "it ends soon");
    let Look::Old(old) = at(61) else {
      panic!("not old");
    };
    assert_eq!(
      seconds(&old.bytes(old.born + Duration::from_secs(61))),
      [30, 30]
    );
    assert!(!old.is_left_alone(now + Duration::from_secs(61)));
    old.has_failed(now + Duration::from_secs(61));
    assert!(old.is_left_alone(now + Duration::from_secs(63)));
    assert!(!old.is_left_alone(now + Duration::from_secs(67)));
    assert!(matches!(at(170), Look::Nothing));
  }

  #[test]
  fn nothing_is_kept_as_long_as_the_zone_says() {
    let lives = |code, seconds: Option<u32>| {
      let records = seconds.map(|seconds| ("example.com", Rtype::SOA, 500, soa(seconds)));
      let records: Vec<_> = records.into_iter().collect();
      answer("x.example.com", code, &records).lives.as_secs()
    };
    assert_eq!(lives(Rcode::NXDOMAIN, Some(90)), 90);
    assert_eq!(lives(Rcode::NOERROR, Some(900)), 500);
    assert_eq!(lives(Rcode::NXDOMAIN, None), 0, "nobody knows how long");
    assert_eq!(lives(Rcode::SERVFAIL, None), 5);
  }

  #[test]
  fn what_nobody_asks_for_goes_first() {
    let cache = Cache::new(config());
    let now = Instant::now();
    let key = |number: usize| Key::of(&asked(&format!("host-{number}.test"), Rtype::A));
    let put = |number: usize| {
      let name = format!("host-{number}.test");
      let kept = answer(&name, Rcode::NOERROR, &[(&name, Rtype::A, 500, vec![0; 4])]);
      cache.put(key(number), &Arc::new(kept));
    };
    put(0);
    for number in 1..2000 {
      put(number);
      assert!(
        matches!(cache.look(&key(0), now), Look::Fresh(..)),
        "{number}"
      );
    }
    let (entries, bytes) = cache.size();
    assert!((50..300).contains(&entries), "{entries}");
    assert!(bytes <= config().memory, "{bytes}");
    assert!(matches!(cache.look(&key(1), now), Look::Nothing));
  }

  #[tokio::test]
  async fn many_wait_for_one_question() {
    let cache = Arc::new(Cache::new(config()));
    let key = Key::of(&asked("www.example.com", Rtype::A));
    let (first, asking) = cache.join(&key).expect("room");
    let asking = asking.expect("the first one asks");
    let (second, nobody) = cache.join(&key).expect("room");
    assert!(nobody.is_none());
    let kept = answer(
      "www.example.com",
      Rcode::NOERROR,
      &[("www.example.com", Rtype::A, 60, vec![10, 0, 0, 1])],
    );
    asking.done(Outcome::Answer {
      kept: Arc::new(kept),
      server: "a server".into(),
    });
    for waiting in [first, second] {
      assert!(matches!(waiting.outcome().await, Outcome::Answer { .. }));
    }
    assert!(matches!(cache.look(&key, Instant::now()), Look::Fresh(..)));
    let (waiting, asking) = cache.join(&key).expect("room");
    drop(asking.expect("the last one is over"));
    assert!(matches!(waiting.outcome().await, Outcome::Nothing));
  }

  #[test]
  fn each_client_gets_an_answer_to_its_own_question() {
    let mut question = asked("wWw.example.com", Rtype::A);
    let all = [("www.example.com", Rtype::A, 60, vec![10, 0, 0, 1])];
    let kept = answer("www.EXAMPLE.com", Rcode::NOERROR, &all);
    let bytes = kept.bytes(Instant::now());
    let done = finish(bytes.clone(), &question, Finish::default());
    let message = Message::from_slice(&done).expect("a message");
    let asked_for = message.sole_question().expect("one").qname().to_string();
    assert_eq!(asked_for, "wWw.example.com");
    assert_eq!(message.header().id(), 77);
    assert!(message.header().rd() && !message.header().ra() && message.opt().is_some());
    assert!(read_answer(&done, 77, &question).is_some());
    assert!(read_answer(&done, 78, &question).is_none(), "another id");
    let other = asked("www.example.org", Rtype::A);
    assert!(read_answer(&done, 77, &other).is_none(), "another name");

    let small = Finish {
      largest: Some(50),
      can_recurse: true,
      ..Finish::default()
    };
    let cut = finish(bytes.clone(), &question, small);
    let message = Message::from_slice(&cut).expect("a message");
    let counts = message.header_counts();
    assert!(message.header().tc() && message.header().ra());
    assert_eq!((counts.ancount(), counts.arcount()), (0, 1));
    question.extended = None;
    let plain = finish(bytes, &question, Finish::default());
    let message = Message::from_slice(&plain).expect("a message");
    assert!(message.opt().is_none() && !message.header().tc());
    let refused = only(Rcode::REFUSED, &question, Finish::default());
    let message = Message::from_slice(&refused).expect("a message");
    assert_eq!(message.header().rcode(), Rcode::REFUSED);
  }

  #[test]
  fn a_broken_answer_is_none() {
    let question = asked("www.example.com", Rtype::A);
    let sent = ask(&question, 99);
    let sent = Message::from_slice(&sent).expect("a message");
    assert!(sent.header().rd() && sent.opt().is_some());
    assert_eq!(sent.sole_question().expect("one").qtype(), Rtype::A);
    let all = [
      (
        "www.example.com",
        Rtype::CNAME,
        60,
        b"\x03web\x07example\x03com\x00".to_vec(),
      ),
      ("web.example.com", Rtype::A, 60, vec![10, 0, 0, 1]),
    ];
    let good = answer("www.example.com", Rcode::NOERROR, &all).bytes(Instant::now());
    let whole = read_answer(&good, 0, &question).expect("an answer");
    assert_eq!(whole.answers.len(), 2);
    assert!(Kept::new(&whole, &question, &config(), Instant::now()).is_some());
    for length in 0..good.len() {
      let cut = good.get(..length).expect("a part");
      assert!(read_answer(cut, 0, &question).is_none(), "{length}");
    }
    for place in 0..good.len() {
      for value in [0, 1, 0x3f, 0x40, 0xc0, 0xff] {
        let mut bad = good.clone();
        *bad.get_mut(place).expect("a byte") = value;
        if let Some(reply) = read_answer(&bad, 0, &question) {
          let _ = Kept::new(&reply, &question, &config(), Instant::now());
        }
        let _ = ttl_places(&bad);
      }
    }
  }
}
