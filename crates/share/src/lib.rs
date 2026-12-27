//! Several gateways as one: what one of them learns, the others know a moment later, and a change
//! of the config is a change on all of them or on none.

mod addresses;
mod configs;
mod exchange;
mod handover;
mod said;

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use limentin_base::{Level, Name, log};
pub use limentin_cluster::MemberStatus;
use limentin_cluster::{Answering, Carried, Cluster, Host, Secrets};
use limentin_config::Cluster as Config;
use limentin_proxy::{Elsewhere, Gateway, Moved, Others, Said, Waiting};
use serde::Serialize;
use tokio::task::spawn_blocking;
use tokio::time::{MissedTickBehavior, interval};

use crate::addresses::Addresses;
pub use crate::configs::{Changing, Configs, Doing, NotEverywhere};
use crate::handover::Older;
pub use crate::handover::{Inheritance, Line};
pub use crate::said::{Answer, Version};
use crate::said::{News, Purged, Question, read, read_news, write, write_news};

/// How long the others may not know what is new.
const TELL: Duration = Duration::from_millis(100);
/// How often to look whether somebody stayed behind, and whether there is a new secret.
const LOOK: Duration = Duration::from_secs(5);
/// Somebody waits for it.
const SETTLE: Duration = Duration::from_secs(1);
/// For a provider to answer.
const RENEW: Duration = Duration::from_secs(15);
/// A packet of a client for a connection of the other gateway, and an answer to one.
const TO_CONNECTION: u8 = 1;
const TO_CLIENT: u8 = 2;
/// Remembered, for gateways that weren't there.
const MOST_PURGES: usize = 1000;

/// This gateway among others, if its config says that there are some.
pub struct Share {
  gateway: Weak<Gateway>,
  configs: OnceLock<Weak<dyn Configs>>,
  open: Mutex<Option<Open>>,
  purges: Mutex<Purges>,
  /// Which config each of the others uses.
  uses: Mutex<HashMap<Name, u64>>,
  /// Whose connections have which id.
  servers: Mutex<HashMap<Vec<u8>, Name>>,
  myself: OnceLock<Weak<Self>>,
  addresses: Addresses,
  older: Mutex<Option<Older>>,
  /// Another process may have taken over, or is doing it.
  is_leaving: AtomicBool,
  /// It doesn't come back to the others.
  has_left: AtomicBool,
}

#[derive(Clone)]
struct Open {
  config: Config,
  /// To see whether there is another secret.
  key: [u8; 32],
  cluster: Arc<Cluster>,
  since: Instant,
}

#[derive(Default)]
struct Purges {
  mine: VecDeque<Purged>,
  done: HashSet<u64>,
  in_order: VecDeque<u64>,
}

/// What the config API says about it.
#[derive(Debug, Serialize)]
pub struct ShareStatus {
  pub name: String,
  pub others: Vec<OtherStatus>,
}

#[derive(Debug, Serialize)]
pub struct OtherStatus {
  #[serde(flatten)]
  pub member: MemberStatus,
  /// The number of its config.
  pub config: Option<u64>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// In milliseconds since 1970.
#[must_use]
pub fn now() -> u64 {
  let now = SystemTime::now().duration_since(UNIX_EPOCH);
  let now = now.map_or(0, |now| now.as_millis());
  u64::try_from(now).unwrap_or(0)
}

impl Share {
  #[must_use]
  pub fn new(gateway: &Arc<Gateway>) -> Arc<Self> {
    let share = Arc::new(Self {
      gateway: Arc::downgrade(gateway),
      configs: OnceLock::new(),
      open: Mutex::default(),
      purges: Mutex::default(),
      uses: Mutex::default(),
      servers: Mutex::default(),
      myself: OnceLock::new(),
      addresses: Addresses::default(),
      older: Mutex::default(),
      is_leaving: AtomicBool::new(false),
      has_left: AtomicBool::new(false),
    });
    let _ = share.myself.set(Arc::downgrade(&share));
    gateway.work_with(Arc::clone(&share) as _);
    share
  }

  /// Goes to the others, if the config names some, now or later.
  ///
  /// # Errors
  /// When the address for them can't be opened, or there is no secret.
  pub async fn start(self: &Arc<Self>, configs: Weak<dyn Configs>) -> Result<(), String> {
    let _ = self.configs.set(configs);
    self.follow_config(true).await?;
    self.keep_telling();
    Ok(())
  }

  fn keep_telling(self: &Arc<Self>) {
    tokio::spawn(tell_again_and_again(Arc::downgrade(self)));
  }

  /// How this gateway calls itself in its news.
  fn own_name(&self) -> Option<Name> {
    let name = self.open().map(|open| open.cluster.name().clone());
    name.or_else(|| Name::try_from("limentin").ok())
  }

  fn hear_older(&self, all: Vec<News>) {
    let (Some(gateway), Some(me)) = (self.gateway.upgrade(), self.own_name()) else {
      return;
    };
    let parts = gateway.parts();
    for news in all {
      if let Some(News::Table(change)) = exchange::hear(&parts, &me, news) {
        // Without this table, there is nothing to change.
        let _ = parts.tables().hear(change);
      }
    }
  }

  /// Takes over from the process before. `open` lets the clients in, and after that it is told that
  /// it can go. Then this one goes to the others, if there are some.
  ///
  /// # Errors
  /// When the addresses can't be used. Then the process before goes on.
  pub async fn take_over(
    self: &Arc<Self>,
    from: Inheritance,
    configs: Weak<dyn Configs>,
    open: impl Future<Output = Result<(), String>>,
  ) -> Result<(), String> {
    let wrong = |error: std::io::Error| format!("the running gateway: {error}");
    let _ = self.configs.set(configs);
    let (older, last) = Older::new(from.line).map_err(wrong)?;
    *lock(&self.older) = Some(older);
    self.addresses.inherit(from.has);
    self.hear_older(from.news);
    open.await?;
    let is_told = lock(&self.older).as_ref().is_some_and(Older::say_ready);
    if !is_told {
      return Err("the running gateway is gone".to_owned());
    }
    let last = spawn_blocking(move || last.receive()).await;
    match last {
      Ok(Ok(news)) => self.hear_older(news),
      _ => {
        Level::Warning.log("the gateway before this one ended early, so its last news are missing")
      }
    }
    if let Err(error) = self.follow_config(true).await {
      // It is tried again.
      Level::Error.log(&format!("cluster: {error}"));
    }
    self.keep_telling();
    Ok(())
  }

  /// Gives everything to a new process and tells its process id. After that, this one only finishes
  /// what is open.
  ///
  /// # Errors
  /// When the new process doesn't get ready. Then everything goes on here.
  pub async fn hand_over(
    self: &Arc<Self>,
    mut line: Line,
    versions: Vec<Version>,
  ) -> Result<u32, String> {
    let (Some(gateway), Some(me)) = (self.gateway.upgrade(), self.own_name()) else {
      return Err("the gateway is stopping".to_owned());
    };
    let came = {
      let gateway = Arc::downgrade(&gateway);
      move |for_calls, moved: Moved<'_>| {
        if let Some(gateway) = gateway.upgrade() {
          gateway.came_back(for_calls, moved);
        }
      }
    };
    let news = self.news(&me, true);
    self.is_leaving.store(true, Ordering::Relaxed);
    let hear = came.clone();
    let given = Arc::clone(&gateway);
    let has = self.addresses.mine();
    let ready = spawn_blocking(move || {
      let sockets = given.sockets().all()?;
      line.bequeath(versions, given.run(), has, news, &sockets)?;
      drop(sockets);
      let id = line.wait_until_ready(hear)?;
      Ok::<_, std::io::Error>((line, id))
    });
    let ready = ready.await.map_err(|error| error.to_string());
    let (line, id) = match ready.and_then(|ready| ready.map_err(|error| error.to_string())) {
      Ok(ready) => ready,
      Err(error) => {
        self.is_leaving.store(false, Ordering::Relaxed);
        return Err(format!("the new process was not ready: {error}"));
      }
    };
    gateway.give_away();
    self.has_left.store(true, Ordering::Relaxed);
    self.addresses.leave();
    self.pause().await;
    let news = self.news(&me, true);
    if let Ok(Err(error)) = spawn_blocking(move || line.say_goodbye(&news, came)).await {
      Level::Warning.log(&format!(
        "the new process has not heard everything: {error}"
      ));
    }
    Ok(id)
  }

  /// Whether clients come to an address that another gateway takes over.
  #[must_use]
  pub fn has_addresses(&self) -> bool {
    !self.addresses.mine().is_empty()
  }

  /// Leaves the others for good.
  pub async fn leave(&self) {
    self.has_left.store(true, Ordering::Relaxed);
    self.stop().await;
  }

  /// Leaves the others, but this gateway is back at once.
  async fn pause(&self) {
    self.close(News::BackSoon).await;
  }

  async fn stop(&self) {
    self.addresses.give_back();
    self.close(News::Has(Vec::new())).await;
  }

  /// Everybody who is here knows the last news before it goes.
  async fn close(&self, last: News) {
    let open = lock(&self.open).take();
    if let Some(open) = open {
      let mut news = self.news(open.cluster.name(), false);
      news.push(last);
      self.ask_all(&open, &Question::Hear(news), SETTLE).await;
      open.cluster.stop();
    }
  }

  #[must_use]
  pub fn status(&self) -> Option<ShareStatus> {
    let open = self.open()?;
    let uses = lock(&self.uses);
    let config = |member: &MemberStatus| {
      let name = Name::try_from(member.name.as_str()).ok()?;
      uses.get(&name).copied()
    };
    let others = open.cluster.status().into_iter();
    let others = others.map(|member| OtherStatus {
      config: config(&member),
      member,
    });
    Some(ShareStatus {
      name: open.cluster.name().to_string(),
      others: others.collect(),
    })
  }

  /// Whether a change of the config is one on all gateways.
  #[must_use]
  pub fn has_same_config(&self) -> bool {
    self.open().is_some_and(|open| open.config.same_config)
  }

  fn open(&self) -> Option<Open> {
    lock(&self.open).clone()
  }

  fn configs(&self) -> Option<Arc<dyn Configs>> {
    self.configs.get().and_then(Weak::upgrade)
  }

  /// Opens or closes the way to the others when the config says so. With `all`, it looks into the
  /// file with the secret too.
  async fn follow_config(self: &Arc<Self>, all: bool) -> Result<(), String> {
    let gateway = self.gateway.upgrade();
    let Some(gateway) = gateway.filter(|_| !self.has_left.load(Ordering::Relaxed)) else {
      return Ok(());
    };
    let wanted = gateway.parts().config().cluster.clone();
    let open = self.open();
    let Some(wanted) = wanted else {
      self.stop().await;
      return Ok(());
    };
    if !all && open.as_ref().is_some_and(|open| open.config == wanted) {
      return Ok(());
    }
    let file = wanted.secret_file.clone();
    let secrets = spawn_blocking(move || Secrets::load(&file)).await;
    let secrets = secrets.map_err(|error| error.to_string())??;
    let key = secrets.key("news of a secret");
    if let Some(open) = open {
      let fixed = |one: &Config| (one.name.clone(), one.listen, one.silence);
      if fixed(&open.config) == fixed(&wanted) && open.key == key {
        open.cluster.look_for(&wanted.members);
        if let Some(open) = lock(&self.open).as_mut() {
          open.config = wanted;
        }
        return Ok(());
      }
      self.pause().await;
    }
    exchange::begin(&gateway.parts());
    let host = Arc::downgrade(self) as Weak<dyn Host>;
    let cluster = Cluster::open(&wanted, &secrets, host).await?;
    *lock(&self.open) = Some(Open {
      config: wanted.clone(),
      key,
      cluster: Arc::clone(&cluster),
      since: Instant::now(),
    });
    cluster.start(&wanted.members);
    log(&format!(
      "cluster: this is {}, and listens for the others on {}",
      wanted.name, wanted.listen
    ));
    Ok(())
  }

  fn news(&self, me: &Name, everything: bool) -> Vec<News> {
    let Some(gateway) = self.gateway.upgrade() else {
      return Vec::new();
    };
    exchange::collect(&gateway.parts(), me, everything)
  }

  fn tell_news(&self, open: &Open) {
    let news = self.news(open.cluster.name(), false);
    self.tell(open, &news);
  }

  fn tell(&self, open: &Open, news: &[News]) {
    write_news(news)
      .iter()
      .for_each(|some| open.cluster.tell(some));
  }

  /// The config that this gateway uses, if all have to use the same.
  fn config_for_all(&self, open: &Open) -> Option<Version> {
    let configs = self.configs().filter(|_| open.config.same_config)?;
    Some(configs.now())
  }

  fn hear_all(&self, from: &Name, all: Vec<News>) {
    let (Some(gateway), Some(open)) = (self.gateway.upgrade(), self.open()) else {
      return;
    };
    let parts = gateway.parts();
    for news in all {
      match exchange::hear(&parts, open.cluster.name(), news) {
        Some(News::Table(change)) => {
          let gateway = Arc::clone(&gateway);
          // It reads the file of the table. Without this table, there is nothing to change.
          spawn_blocking(move || gateway.parts().tables().hear(change));
        }
        Some(News::Purge(purged)) => {
          if lock(&self.purges).is_new(purged.id) {
            let gateway = Arc::clone(&gateway);
            tokio::spawn(async move { gateway.purge_here(&purged.cache, purged.what).await });
          }
        }
        Some(News::Config(theirs)) => {
          lock(&self.uses).insert(from.clone(), theirs.number);
          let ours = self.config_for_all(&open);
          if ours.is_some_and(|ours| theirs.wins_over(&ours))
            && let Some(configs) = self.configs()
          {
            let from = from.clone();
            tokio::spawn(async move { configs.meet(&from, theirs).await });
          }
        }
        Some(News::Uses(number)) => {
          lock(&self.uses).insert(from.clone(), number);
          let ours = self.config_for_all(&open);
          // It gets the whole one. Whoever has it already leaves it.
          if let Some(ours) = ours.filter(|ours| ours.number > number) {
            self.tell(&open, &[News::Config(ours)]);
          }
        }
        Some(News::Has(all)) => self.addresses.hear(from, all),
        Some(News::Sites(sites)) => parts.dns().sites.hear(from.as_str(), sites),
        Some(News::BackSoon) => {
          let until = Instant::now() + open.config.silence;
          self.addresses.wait_for(from, until);
        }
        Some(News::ServerId(id)) => {
          let mut servers = lock(&self.servers);
          servers.retain(|_, name| name != from);
          servers.insert(id, from.clone());
        }
        Some(News::Forget) => {
          if let Some(configs) = self.configs() {
            configs.forget(from);
          }
        }
        _ => {}
      }
    }
  }

  async fn reply(self: Arc<Self>, from: Name, question: Question) -> Answer {
    let done = |result: Result<(), String>| match result {
      Ok(()) => Answer::Done,
      Err(error) => Answer::No(error),
    };
    let Some(configs) = self.configs() else {
      return Answer::Busy;
    };
    match question {
      // It was heard already.
      Question::Hear(_) => Answer::Done,
      Question::Renew { sign_in, key } => {
        let (Some(gateway), Some(open)) = (self.gateway.upgrade(), self.open()) else {
          return Answer::Busy;
        };
        let parts = gateway.parts();
        let part = Name::try_from(sign_in.as_str()).ok();
        let part = part.and_then(|name| parts.access().sign_ins.get(&name));
        if let Some(part) = part {
          let _ = part.it.who_has(&key).await;
        }
        let news = self.news(open.cluster.name(), false);
        // The others have to know it too.
        self.tell(&open, &news);
        Answer::News(news)
      }
      Question::Prepare(version) => configs.prepare(&from, version).await,
      Question::Take(version) => {
        lock(&self.uses).insert(from.clone(), version.number);
        done(configs.take(&from, version).await)
      }
      Question::Save => done(configs.save_here().await),
    }
  }

  async fn ask_all(&self, open: &Open, what: &Question, time: Duration) -> Vec<(Name, Answer)> {
    let answers = open.cluster.ask(&write(what), time).await.into_iter();
    let answers = answers.map(|(name, answer)| {
      let answer = answer.and_then(|answer| read(&answer));
      let late = || Answer::No("it didn't answer in time".to_owned());
      (name, answer.unwrap_or_else(late))
    });
    answers.collect()
  }

  /// Every now and then: nobody may stay behind.
  fn look_after(&self) {
    let Some(open) = self.open() else {
      return;
    };
    if let Some(config) = self.config_for_all(&open) {
      self.tell(&open, &[News::Uses(config.number)]);
    }
    if let Some(gateway) = self.gateway.upgrade() {
      let sites = exchange::sites(&gateway.parts(), open.cluster.name(), true);
      sites
        .into_iter()
        .for_each(|sites| self.tell(&open, &[sites]));
    }
  }
}

impl Purges {
  fn is_new(&mut self, id: u64) -> bool {
    if !self.done.insert(id) {
      return false;
    }
    self.in_order.push_back(id);
    if self.in_order.len() > MOST_PURGES
      && let Some(oldest) = self.in_order.pop_front()
    {
      self.done.remove(&oldest);
    }
    true
  }
}

impl Host for Share {
  fn hear(&self, from: &Name, news: Bytes) {
    self.hear_all(from, read_news(&news));
  }

  fn answer(&self, from: &Name, question: Bytes) -> Answering {
    let question: Option<Question> = read(&question);
    let myself = self.myself.get().and_then(Weak::upgrade);
    let from = from.clone();
    let mut question = question;
    if let Some(Question::Hear(news)) = &mut question {
      self.hear_all(&from, std::mem::take(news));
    }
    Box::pin(async move {
      let answer = match (myself, question) {
        (Some(myself), Some(question)) => myself.reply(from, question).await,
        _ => Answer::No("it doesn't know this question".to_owned()),
      };
      write(&answer)
    })
  }

  fn everything(&self) -> Vec<Bytes> {
    let Some(open) = self.open() else {
      return Vec::new();
    };
    let mut news = self.news(open.cluster.name(), true);
    let purges = lock(&self.purges).mine.clone();
    news.extend(purges.into_iter().map(News::Purge));
    news.extend(self.config_for_all(&open).map(News::Config));
    let own = self.gateway.upgrade();
    news.push(News::Has(self.addresses.mine()));
    news.extend(own.map(|own| News::ServerId(own.own_server_id())));
    write_news(&news)
  }

  fn carry(&self, from: &Name, carried: Carried<'_>) {
    let Some(gateway) = self.gateway.upgrade() else {
      return;
    };
    let moved = Moved {
      port: carried.port,
      client: carried.client,
      to: carried.to,
      bytes: carried.bytes,
    };
    match carried.kind {
      TO_CONNECTION => gateway.quic_ports().came(from, moved),
      TO_CLIENT => gateway.quic_ports().answer(moved),
      _ => {}
    }
  }
}

fn carried(kind: u8, moved: Moved<'_>) -> Carried<'_> {
  Carried {
    kind,
    port: moved.port,
    client: moved.client,
    to: moved.to,
    bytes: moved.bytes,
  }
}

impl Elsewhere for Share {
  fn pass_on(&self, server: &[u8], moved: Moved<'_>) -> bool {
    let who = lock(&self.servers).get(server).cloned();
    let open = lock(&self.open);
    let both = who.zip(open.as_ref());
    both.is_some_and(|(who, open)| open.cluster.pass_on(&who, &carried(TO_CONNECTION, moved)))
  }

  fn pass_to_older(&self, for_calls: bool, moved: Moved<'_>) -> bool {
    // For a connection of the process that takes over. QUIC here must not say that it is unknown.
    let is_leaving = self.is_leaving.load(Ordering::Relaxed);
    let mut older = lock(&self.older);
    let is_passed = older
      .as_ref()
      .is_some_and(|older| older.pass(for_calls, moved));
    if !is_passed {
      *older = None;
    }
    is_passed || is_leaving
  }

  fn send_back(&self, by: &Name, moved: Moved<'_>) {
    if let Some(open) = lock(&self.open).as_ref() {
      open.cluster.pass_on(by, &carried(TO_CLIENT, moved));
    }
  }
}

impl Others for Share {
  fn settle(&self) -> Waiting<'_> {
    Box::pin(async {
      let Some(open) = self.open() else {
        return;
      };
      let news = self.news(open.cluster.name(), false);
      if !news.is_empty() {
        self.ask_all(&open, &Question::Hear(news), SETTLE).await;
      }
    })
  }

  fn renew<'a>(&'a self, sign_in: &'a Name, key: String) -> Waiting<'a> {
    Box::pin(async move {
      let Some(open) = self.open() else {
        return;
      };
      let me = open.cluster.name().clone();
      let mut all = open.cluster.here();
      all.push(me.clone());
      let Some(who) = who_does(&all, &key).filter(|who| **who != me) else {
        return;
      };
      let sign_in = sign_in.to_string();
      let question = write(&Question::Renew { sign_in, key });
      let answer = open.cluster.ask_one(who, &question, RENEW).await;
      if let Some(Answer::News(news)) = answer.and_then(|answer| read(&answer)) {
        self.hear_all(who, news);
      }
    })
  }

  fn members(&self) -> Vec<(String, bool)> {
    let all = self.open().map(|open| open.cluster.status());
    let all = all.unwrap_or_default().into_iter();
    all.map(|member| (member.name, member.is_here)).collect()
  }

  fn tell(&self, what: Said) {
    let news = match what {
      Said::Table(change) => News::Table(change),
      Said::Purge(cache, what) => {
        // Its keys are random.
        let id = RandomState::new().hash_one(now());
        let purged = Purged { id, cache, what };
        let mut purges = lock(&self.purges);
        purges.is_new(id);
        purges.mine.push_back(purged.clone());
        if purges.mine.len() > MOST_PURGES {
          purges.mine.pop_front();
        }
        News::Purge(purged)
      }
    };
    if let Some(open) = self.open() {
      Self::tell(self, &open, &[news]);
    }
  }
}

/// Everybody chooses the same one for a key, and when one goes, only its keys go to others.
fn who_does<'a>(all: &'a [Name], key: &str) -> Option<&'a Name> {
  all.iter().max_by_key(|name| {
    let bytes = name.as_str().bytes().chain([0]).chain(key.bytes());
    // FNV-1a, which every version of the gateway does in the same way.
    let hash = bytes.fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
      (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    // Its high bits say little about the last bytes.
    let hash = (hash ^ (hash >> 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (hash ^ (hash >> 29), name.as_str())
  })
}

async fn tell_again_and_again(share: Weak<Share>) {
  let mut ticks = interval(TELL);
  ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
  let mut looked = Instant::now();
  let mut trouble = String::new();
  loop {
    ticks.tick().await;
    let Some(share) = share.upgrade() else {
      return;
    };
    let all = looked.elapsed() >= LOOK;
    if all {
      looked = Instant::now();
      share.look_after();
    }
    match share.follow_config(all).await {
      Ok(()) => trouble.clear(),
      Err(error) if error == trouble => {}
      Err(error) => {
        Level::Error.log(&format!("cluster: {error}"));
        trouble = error;
      }
    }
    if let Some(open) = share.open() {
      if let Some(gateway) = share.gateway.upgrade() {
        let here = share.addresses.present(&open);
        gateway.parts().dns().sites.are_here(&here);
      }
      share.tell_news(&open);
      if share.addresses.look(&open) || all {
        share.tell(&open, &[News::Has(share.addresses.mine())]);
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn all_ask_the_same_gateway_and_only_few_keys_move() {
    let names = ["a", "b", "c"].map(|name| Name::try_from(name).expect("a name"));
    let other_order: Vec<Name> = names.iter().rev().cloned().collect();
    let without_c = names.get(..2).expect("two");
    let mut each = HashMap::new();
    for number in 0..3000 {
      let key = number.to_string();
      let who = who_does(&names, &key).expect("one");
      assert_eq!(who_does(&other_order, &key), Some(who));
      if who.as_str() != "c" {
        assert_eq!(who_does(without_c, &key), Some(who));
      }
      *each.entry(who).or_insert(0) += 1;
    }
    assert!(each.values().all(|count| *count > 800), "{each:?}");
  }

  #[test]
  fn nothing_is_purged_twice() {
    let mut purges = Purges::default();
    assert!(purges.is_new(1));
    assert!(!purges.is_new(1));
    for id in 2..5000 {
      assert!(purges.is_new(id));
    }
    assert_eq!(purges.done.len(), MOST_PURGES);
  }
}
