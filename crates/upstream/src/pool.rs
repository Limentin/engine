use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard};
use std::time::Instant;

use http::{HeaderMap, HeaderValue, StatusCode};
use limentin_base::{Name, Place};
use limentin_config::{self as config, Balance, ServerState, StickyBy};
use limentin_workers::Each;
use serde::Serialize;
use tokio::sync::Notify;
use tokio::time::timeout_at;

use crate::balance::{self, Candidate};
use crate::dial::Dial;
use crate::member::{Member, lock};
use crate::protect::{Budget, Failures};
use crate::send::Server;
use crate::sticky::{self, StickyNews, Table};
use crate::vitals::Readiness;

/// The servers of one pool, as one config describes them.
pub struct Pool {
  pub(crate) config: config::Pool,
  pub(crate) dial: Dial,
  /// Changes when a name gets other addresses.
  members: Each<RwLock<Arc<Vec<Arc<Member>>>>>,
  shared: Arc<Shared>,
}

/// What stays when the config changes.
pub(crate) struct Shared {
  /// One request at a time chooses, or two would both take the server whose turn it is.
  turn: Mutex<usize>,
  waiting: AtomicUsize,
  freed: Notify,
  table: Mutex<Table>,
  failures: Mutex<Failures>,
  budget: Budget,
}

/// How much speaks against a server, by its address and the requests that it is working on. The one
/// with the least gets the request, and never one with `INFINITY`.
pub type Scores<'a> = dyn Fn(Place, usize) -> f64 + Send + Sync + 'a;

/// What a request brings to the choice of a server.
pub struct Ask<'a> {
  pub client: IpAddr,
  pub path: &'a str,
  pub headers: &'a HeaderMap,
  /// The servers that already failed this request.
  pub tried: &'a [Place],
  /// The server that has what the request is about, such as its call. No other will do, but this one
  /// may be leaving.
  pub only: Option<Place>,
  /// What always leads to the same server, whatever the balancing of the pool is.
  pub key: Option<&'a str>,
  /// What [`Pool::hash_key`] says about it.
  pub hash: Option<&'a str>,
  /// Instead of the balancing of the pool, for those who know more about the servers.
  pub scores: Option<&'a Scores<'a>>,
}

/// A place on a server. Dropping it frees the place.
pub struct Taken {
  member: Arc<Member>,
  pool: Name,
  passive: config::Passive,
  adaptive: Option<config::Adaptive>,
  failing: Option<config::Failing>,
  shared: Arc<Shared>,
  since: Instant,
  /// To add to the answer, so that the client comes back to this server.
  pub set_cookie: Option<HeaderValue>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoServer {
  /// None is up.
  Down,
  /// Each one works on as many requests as it may.
  Busy,
  /// The pool fails so much that this request is better not sent.
  Failing,
}

#[derive(Debug, Serialize)]
pub struct PoolStatus {
  pub name: String,
  pub waiting: usize,
  pub sticky_clients: usize,
  /// TLS connections to the servers.
  pub tls: Option<TlsStatus>,
  pub servers: Vec<ServerStatus>,
}

impl PoolStatus {
  /// Says which servers get no requests now, and why.
  #[must_use]
  pub fn missing(&self) -> Vec<String> {
    let is_there = |server: &&ServerStatus| matches!(server.state, "up" | "unproven");
    let mut lines: Vec<String> = self
      .servers
      .iter()
      .filter(|server| !is_there(server))
      .map(|server| {
        let trouble = server.last_trouble.as_ref().map(|last| &last.what);
        match server.reason.as_ref().or(trouble) {
          Some(why) => format!("{} is {}: {why}", server.address, server.state),
          None => format!("{} is {}", server.address, server.state),
        }
      })
      .collect();
    if !self.servers.iter().any(|server| is_there(&server)) {
      lines.push("no server of it is up".to_owned());
    }
    lines
  }
}

#[derive(Debug, Serialize)]
pub struct TlsStatus {
  pub connections: u64,
  /// Those whose keys a quantum computer can't find.
  pub post_quantum: u64,
}

#[derive(Debug, Serialize)]
pub struct ServerStatus {
  pub address: String,
  /// `up`, `unproven`, `paused`, `down`, `drain` or `offline`.
  pub state: &'static str,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub reason: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub last_trouble: Option<LastTrouble>,
  pub group: u32,
  pub weight: u32,
  pub active: usize,
  pub requests: u64,
  pub failures: u64,
  pub latency_ms: f64,
  /// The most requests at the same time, if there is a limit.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub limit: Option<usize>,
}

/// What went wrong with a request, whether or not the server counts as up.
#[derive(Debug, Serialize)]
pub struct LastTrouble {
  pub what: String,
  pub seconds_ago: u64,
}

impl Shared {
  pub fn new() -> Self {
    Self {
      turn: Mutex::new(0),
      waiting: AtomicUsize::new(0),
      freed: Notify::new(),
      table: Mutex::new(Table::new(0, std::time::Duration::ZERO)),
      failures: Mutex::new(Failures::new(Instant::now())),
      budget: Budget::new(),
    }
  }
}

/// Requests without the key would all end up on one server, so they go to the better of two.
fn by_hash(candidates: &[Candidate], key: Option<&str>) -> Option<usize> {
  match key {
    Some(key) => balance::hash(candidates, key.as_bytes()),
    None => balance::random_two(candidates, |most| fastrand::u64(..most)),
  }
}

impl Pool {
  pub(crate) fn new(
    config: config::Pool,
    dial: Dial,
    shared: Arc<Shared>,
    members: Vec<Arc<Member>>,
  ) -> Self {
    if let Some(config::Sticky {
      by: StickyBy::Table { entries, .. },
      lifetime: Some(lifetime),
      ..
    }) = &config.sticky
    {
      lock(&shared.table).resize(*entries, *lifetime);
    }
    let members = Arc::new(members);
    Self {
      config,
      dial,
      members: Each::new(|| RwLock::new(Arc::clone(&members))),
      shared,
    }
  }

  pub(crate) fn shared(&self) -> Arc<Shared> {
    Arc::clone(&self.shared)
  }

  pub(crate) fn members(&self) -> Arc<Vec<Arc<Member>>> {
    Arc::clone(&self.members_now())
  }

  fn members_now(&self) -> RwLockReadGuard<'_, Arc<Vec<Arc<Member>>>> {
    let mine = self.members.mine().read();
    mine.unwrap_or_else(PoisonError::into_inner)
  }

  pub(crate) fn replace(&self, members: Vec<Arc<Member>>) {
    let members = Arc::new(members);
    for each in self.members.all() {
      *each.write().unwrap_or_else(PoisonError::into_inner) = Arc::clone(&members);
    }
    self.shared.freed.notify_waiters();
  }

  #[must_use]
  pub fn picker(&self) -> Option<&config::Picker> {
    self.config.picker.as_ref()
  }

  #[must_use]
  pub fn retry(&self) -> &config::Retry {
    &self.config.retry
  }

  pub(crate) fn balance(&self) -> &Balance {
    &self.config.balance
  }

  #[must_use]
  pub fn dial(&self) -> &Dial {
    &self.dial
  }

  #[must_use]
  pub fn send_proxy_protocol(&self) -> Option<config::ProxyProtocol> {
    self.config.send_proxy_protocol
  }

  /// Whether a request may be sent once more. Without any limit, a pool in trouble would get all
  /// of its requests twice.
  #[must_use]
  pub fn may_try_again(&self) -> bool {
    self.shared.budget.try_again()
  }

  /// The most requests at the same time for one server.
  fn most(&self, member: &Member) -> Option<usize> {
    let found = self
      .config
      .adaptive
      .map(|bounds| lock(&member.state.limit).now(bounds));
    let said = member.state.report().and_then(|report| report.connections);
    let limits = [member.server.connections, found, said];
    limits.into_iter().flatten().min()
  }

  /// A place on the right server. When all are busy, waits for one as long as the config allows.
  ///
  /// # Errors
  /// When there is no server for this request.
  pub async fn take(&self, ask: &Ask<'_>) -> Result<Taken, NoServer> {
    if ask.tried.is_empty() {
      self.shared.budget.request(self.config.retry.percent);
      if let Some(failing) = self.config.failing {
        let part = lock(&self.shared.failures).refuse(Instant::now(), failing);
        if part > 0.0 && fastrand::f64() < part {
          return Err(NoServer::Failing);
        }
      }
    }
    let busy = match self.try_take(ask) {
      Err(NoServer::Busy) => NoServer::Busy,
      done => return done,
    };
    let Some(queue) = self.config.queue else {
      return Err(busy);
    };
    let Some(_place) = Waiting::enter(&self.shared.waiting, queue.length) else {
      return Err(busy);
    };
    let end = tokio::time::Instant::now() + queue.timeout;
    loop {
      let freed = self.shared.freed.notified();
      // A place that was freed since the last look.
      match self.try_take(ask) {
        Err(NoServer::Busy) => {}
        done => return done,
      }
      if timeout_at(end, freed).await.is_err() {
        return Err(busy);
      }
    }
  }

  fn try_take(&self, ask: &Ask<'_>) -> Result<Taken, NoServer> {
    let members = self.members_now();
    let now = Instant::now();
    if let Some(only) = ask.only {
      return self.take_only(&members, only, ask, now);
    }
    let mut set_cookie = None;
    let mut key = None;
    let sticky = self.config.sticky.as_ref().filter(|_| ask.key.is_none());
    if let Some(sticky) = sticky {
      let mine = match &sticky.by {
        StickyBy::OwnCookie(name) => sticky::cookie(ask.headers, name)
          .and_then(|token| members.iter().find(|member| member.token == token)),
        StickyBy::Table { key: by, .. } => {
          key = sticky::key(by, ask.client, ask.path, ask.headers);
          key
            .as_deref()
            .and_then(|key| lock(&self.shared.table).find(key, now))
            .and_then(|address| members.iter().find(|member| member.address == address))
        }
      };
      if let Some(member) = mine {
        let usable = member.server.state != ServerState::Offline
          && !ask.tried.contains(&member.address)
          && self.readiness(member, now) < Readiness::Paused;
        if usable && member.state.enter(self.most(member)) {
          return Ok(self.taken(member, now, None));
        }
        if sticky.refuse_when_down {
          return Err(if usable {
            NoServer::Busy
          } else {
            NoServer::Down
          });
        }
      }
    }

    let member = self.choose(&members, ask, now)?;
    match sticky.map(|sticky| (sticky, &sticky.by)) {
      Some((sticky, StickyBy::OwnCookie(name))) => {
        set_cookie = sticky::set_cookie(name, &member.token, sticky.lifetime);
      }
      Some((_, StickyBy::Table { .. })) => {
        if let Some(key) = key {
          lock(&self.shared.table).keep(&key, member.address, now);
        }
      }
      None => {}
    }
    Ok(self.taken(&member, now, set_cookie))
  }

  fn take_only(
    &self,
    members: &[Arc<Member>],
    only: Place,
    ask: &Ask<'_>,
    now: Instant,
  ) -> Result<Taken, NoServer> {
    let member = members.iter().find(|member| {
      member.address == only
        && member.server.state != ServerState::Offline
        && !ask.tried.contains(&member.address)
        && self.readiness(member, now) < Readiness::Down
    });
    let member = member.ok_or(NoServer::Down)?;
    // What it has already may go on, however busy it is.
    if member.state.enter(None) {
      Ok(self.taken(member, now, None))
    } else {
      Err(NoServer::Busy)
    }
  }

  /// Picks by the balancing of the pool and takes a place.
  fn choose(
    &self,
    members: &[Arc<Member>],
    ask: &Ask<'_>,
    now: Instant,
  ) -> Result<Arc<Member>, NoServer> {
    if let [only] = members
      && let Some(member) = self.only_one(only, ask, now)
    {
      return member;
    }
    let mut turn = lock(&self.shared.turn);
    let mut usable = self.usable(members, ask.tried, now);
    if usable.is_empty() {
      return Err(NoServer::Down);
    }
    loop {
      usable.retain(|member| {
        let active = member.state.active.load(Ordering::SeqCst);
        self.most(member).is_none_or(|most| active < most)
      });
      let index = self.pick(&usable, ask, now, *turn).ok_or(NoServer::Busy)?;
      *turn = turn.wrapping_add(1);
      let member = usable.get(index).ok_or(NoServer::Busy)?;
      // A sticky client may have taken the last place in between.
      if member.state.enter(self.most(member)) {
        return Ok(Arc::clone(member));
      }
    }
  }

  /// With a single server that is as it should be, there is nothing to choose, and no request has to
  /// wait for another one's choice.
  fn only_one(
    &self,
    member: &Arc<Member>,
    ask: &Ask<'_>,
    now: Instant,
  ) -> Option<Result<Arc<Member>, NoServer>> {
    let is_ordinary = member.server.state == ServerState::Enabled
      && member.server.weight > 0
      && ask.scores.is_none()
      && self.config.slow_start.is_zero()
      && member.state.report().is_none()
      && !ask.tried.contains(&member.address)
      && self.readiness(member, now) == Readiness::Ready;
    is_ordinary.then(|| match member.state.enter(self.most(member)) {
      true => Ok(Arc::clone(member)),
      false => Err(NoServer::Busy),
    })
  }

  /// The servers in use: the healthiest ones, from as few groups as the config allows.
  fn usable<'a>(
    &self,
    members: &'a [Arc<Member>],
    tried: &[Place],
    now: Instant,
  ) -> Vec<&'a Arc<Member>> {
    let able: Vec<_> = members
      .iter()
      .filter(|member| member.server.state == ServerState::Enabled)
      .filter(|member| !member.state.is_leaving())
      .filter(|member| !tried.contains(&member.address))
      .map(|member| (self.readiness(member, now), member))
      .filter(|(readiness, _)| *readiness < Readiness::Down)
      .collect();
    let Some(best) = able.iter().map(|(readiness, _)| *readiness).min() else {
      return Vec::new();
    };
    let mut best: Vec<_> = able
      .into_iter()
      .filter(|(readiness, _)| *readiness == best)
      .map(|(_, member)| member)
      .collect();
    best.sort_by_key(|member| member.server.group);
    // The group in which enough servers are together, or the last one.
    let last = best
      .get(self.config.min_available - 1)
      .or(best.last())
      .map(|member| member.server.group);
    best.retain(|member| Some(member.server.group) <= last);
    best
  }

  fn pick(
    &self,
    members: &[&Arc<Member>],
    ask: &Ask<'_>,
    now: Instant,
    turn: usize,
  ) -> Option<usize> {
    let candidates: Vec<Candidate> = members
      .iter()
      .map(|member| Candidate {
        weight: u64::from(member.server.weight)
          * member.state.share(self.config.slow_start, now)
          * u64::from(member.state.percent())
          / 100,
        active: member.state.active.load(Ordering::Acquire),
        latency: member.state.latency.load(Ordering::Relaxed),
        seed: member.seed,
      })
      .collect();
    if let Some(key) = ask.key {
      return balance::hash(&candidates, key.as_bytes());
    }
    if let Some(scores) = ask.scores {
      let score = |index: usize| {
        let (member, candidate) = (members.get(index)?, candidates.get(index)?);
        let score = scores(member.address, candidate.active);
        (candidate.weight > 0 && score.is_finite()).then_some((index, score))
      };
      // Between equals, everybody has a turn.
      let start = turn.checked_rem(members.len())?;
      let all = (start..members.len()).chain(0..start).filter_map(score);
      return all
        .min_by(|(_, a), (_, b)| a.total_cmp(b))
        .map(|(index, _)| index);
    }
    match &self.config.balance {
      Balance::RoundRobin => {
        let credit = |member: &&Arc<Member>| member.state.credit.load(Ordering::Relaxed);
        let mut credits: Vec<i64> = members.iter().map(credit).collect();
        let picked = balance::round_robin(&candidates, &mut credits);
        for (member, credit) in members.iter().zip(credits) {
          member.state.credit.store(credit, Ordering::Relaxed);
        }
        picked
      }
      Balance::LeastConnections => balance::least(&candidates, turn, balance::connections),
      Balance::LeastTime => balance::least(&candidates, turn, balance::time),
      Balance::Random => balance::random_two(&candidates, |most| fastrand::u64(..most)),
      Balance::Hash(by) => {
        let key = sticky::key(by, ask.client, ask.path, ask.headers);
        by_hash(&candidates, key.as_deref())
      }
      Balance::HashText(_) => by_hash(&candidates, ask.hash),
    }
  }

  fn readiness(&self, member: &Member, now: Instant) -> Readiness {
    let has_checks = self.config.health.is_some();
    member.state.readiness(has_checks, now)
  }

  fn taken(&self, member: &Arc<Member>, since: Instant, set_cookie: Option<HeaderValue>) -> Taken {
    member.state.requests.fetch_add(1, Ordering::Relaxed);
    Taken {
      member: Arc::clone(member),
      pool: self.config.name.clone(),
      passive: self.config.passive,
      adaptive: self.config.adaptive,
      failing: self.config.failing,
      shared: self.shared(),
      since,
      set_cookie,
    }
  }

  /// Which clients went where, as far as the other gateways don't know yet, or all of them.
  #[must_use]
  pub fn news(&self, everything: bool) -> Vec<StickyNews> {
    if !self.has_table() {
      return Vec::new();
    }
    lock(&self.shared.table).news(everything, Instant::now())
  }

  /// Hears from another gateway where a client went.
  pub fn hear(&self, news: StickyNews) {
    if self.has_table() {
      lock(&self.shared.table).hear(news, Instant::now());
    }
  }

  fn has_table(&self) -> bool {
    let sticky = self.config.sticky.as_ref();
    sticky.is_some_and(|sticky| matches!(sticky.by, StickyBy::Table { .. }))
  }

  /// Remembers a client by a cookie that its server just gave it.
  pub fn learn(&self, taken: &Taken, answer: &HeaderMap) {
    if let Some(config::Sticky {
      by: StickyBy::Table {
        key: config::Key::Cookie(name),
        ..
      },
      ..
    }) = &self.config.sticky
      && let Some(value) = sticky::new_cookie(answer, name)
    {
      lock(&self.shared.table).keep(value, taken.member.address, Instant::now());
    }
  }

  /// The server that a token of [`Taken::token`] stands for, if it can still answer.
  #[must_use]
  pub fn find(&self, token: &str) -> Option<Place> {
    let (members, now) = (self.members(), Instant::now());
    let mut members = members.iter();
    let member = members.find(|member| member.token == token)?;
    let is_there =
      member.server.state != ServerState::Offline && self.readiness(member, now) < Readiness::Down;
    is_there.then_some(member.address)
  }

  /// The servers that get requests: their address, their name in the config, and the requests that
  /// they are working on.
  #[must_use]
  pub fn servers(&self) -> Vec<(Place, String, usize)> {
    let members = self.members();
    let members = members
      .iter()
      .filter(|member| member.server.state == ServerState::Enabled);
    let about = |member: &Arc<Member>| {
      let active = member.state.active.load(Ordering::Acquire);
      let host = member.server.address.host().to_owned();
      (member.address, host, active)
    };
    members.map(about).collect()
  }

  /// Whether somebody new could go to one of its servers now.
  #[must_use]
  pub fn takes_clients(&self) -> bool {
    let (members, now) = (self.members(), Instant::now());
    members.iter().any(|member| {
      member.server.state == ServerState::Enabled
        && !member.state.is_leaving()
        && self.readiness(member, now) < Readiness::Down
    })
  }

  /// Whether nothing new may go to a server, so that long connections should look for another one.
  #[must_use]
  pub fn is_leaving(&self, server: Place) -> bool {
    let members = self.members();
    let member = members.iter().find(|member| member.address == server);
    member
      .is_none_or(|member| member.server.state != ServerState::Enabled || member.state.is_leaving())
  }

  #[must_use]
  pub fn status(&self) -> PoolStatus {
    let now = Instant::now();
    let members = self.members();
    let mut servers: Vec<ServerStatus> = members
      .iter()
      .map(|member| {
        let state = &member.state;
        let reason = state.report().and_then(|report| report.why_down());
        let reason = reason.or_else(|| state.vitals().why_down().map(str::to_owned));
        let is_leaving = state.is_leaving();
        ServerStatus {
          address: member.label.clone(),
          state: match (member.server.state, self.readiness(member, now)) {
            (ServerState::Offline, _) => "offline",
            (_, Readiness::Down) => "down",
            (ServerState::Drain, _) => "drain",
            _ if is_leaving => "drain",
            (_, Readiness::Ready) => "up",
            (_, Readiness::Unproven) => "unproven",
            (_, Readiness::Paused) => "paused",
          },
          reason,
          last_trouble: state
            .vitals()
            .last_trouble()
            .map(|(what, ago)| LastTrouble {
              what,
              seconds_ago: ago.as_secs(),
            }),
          group: member.server.group,
          weight: member.server.weight,
          active: state.active.load(Ordering::Relaxed),
          requests: state.requests.load(Ordering::Relaxed),
          failures: state.failures.load(Ordering::Relaxed),
          latency_ms: state.latency.load(Ordering::Relaxed) as f64 / 1000.0,
          limit: self.most(member),
        }
      })
      .collect();
    let found: HashSet<_> = members
      .iter()
      .map(|member| &member.server.address)
      .collect();
    for server in &self.config.servers {
      if !found.contains(&server.address) {
        servers.push(ServerStatus {
          address: server.address.to_string(),
          state: "down",
          reason: Some("the name has no address of its own".to_owned()),
          last_trouble: None,
          group: server.group,
          weight: server.weight,
          active: 0,
          requests: 0,
          failures: 0,
          latency_ms: 0.0,
          limit: None,
        });
      }
    }
    PoolStatus {
      name: self.config.name.to_string(),
      waiting: self.shared.waiting.load(Ordering::Relaxed),
      sticky_clients: lock(&self.shared.table).len(),
      tls: self.dial.tls.as_ref().map(|tls| {
        let numbers = tls.counts.numbers();
        TlsStatus {
          connections: numbers.all,
          post_quantum: numbers.post_quantum,
        }
      }),
      servers,
    }
  }
}

impl Taken {
  #[must_use]
  pub fn server(&self) -> Server<'_> {
    Server {
      address: self.member.address,
      host: self.member.server.address.host(),
    }
  }

  #[must_use]
  pub fn address(&self) -> Place {
    self.member.address
  }

  /// Whether a check or the server itself found out in the meantime that it is down.
  #[must_use]
  pub fn is_down(&self) -> bool {
    self.member.state.says_down() || self.member.state.vitals().why_down().is_some()
  }

  /// Stands for the server in what a client gets, also on the next gateway with the same secret.
  /// It says nothing about the address.
  #[must_use]
  pub fn token(&self) -> &str {
    &self.member.token
  }

  /// The server, for the log.
  #[must_use]
  pub fn label(&self) -> &str {
    &self.member.label
  }

  /// The head of an answer arrived.
  pub fn answered(&self, status: StatusCode) {
    let time = self.since.elapsed();
    self.member.state.answered_in(time);
    if let Some(bounds) = self.adaptive {
      let active = self.member.state.active.load(Ordering::Acquire);
      lock(&self.member.state.limit).answered(time, active, bounds);
    }
    self.count(status.is_server_error());
    self.member.state.request_worked();
    if status.is_server_error() {
      let what = format!("it answered {}", status.as_u16());
      let mut vitals = self.member.state.vitals();
      vitals.went_wrong(&what, Instant::now());
    }
  }

  /// Remembers why there was no answer, and says it with the address of the server.
  pub fn went_wrong(&self, what: &str) -> String {
    self.member.state.vitals().went_wrong(what, Instant::now());
    let line = format!("{}: {what}", self.label());
    let title = format!("pool {}: {line}", self.pool);
    self.member.state.troubles.log(&title);
    line
  }

  /// The server couldn't be reached, broke the connection or stayed silent.
  pub fn failed(&self) {
    if let Some(bounds) = self.adaptive {
      lock(&self.member.state.limit).failed(bounds);
    }
    self.count(true);
    self.member.request_failed(&self.pool, self.passive);
  }
}

impl Taken {
  fn count(&self, is_failure: bool) {
    if let Some(failing) = self.failing {
      lock(&self.shared.failures).add(is_failure, Instant::now(), failing);
    }
  }
}

impl Drop for Taken {
  fn drop(&mut self) {
    self.member.state.active.fetch_sub(1, Ordering::SeqCst);
    // Whoever waits says so first and looks for a free place then. So either we see it here, or it
    // sees our place.
    if self.shared.waiting.load(Ordering::SeqCst) > 0 {
      self.shared.freed.notify_one();
    }
  }
}

/// A place in the queue.
struct Waiting<'a>(&'a AtomicUsize);

impl<'a> Waiting<'a> {
  fn enter(waiting: &'a AtomicUsize, most: usize) -> Option<Self> {
    waiting
      .try_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
        (count < most).then_some(count + 1)
      })
      .ok()
      .map(|_| Self(waiting))
  }
}

impl Drop for Waiting<'_> {
  fn drop(&mut self) {
    self.0.fetch_sub(1, Ordering::AcqRel);
  }
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use limentin_config::Config;
  use tokio::time::timeout;

  use super::*;
  use crate::Pools;

  /// A pool named `p` with these lines in its table.
  async fn pools(lines: &str, before: Option<&Pools>) -> Pools {
    let text = format!(
      r#"
      [[virtual_servers]]
      name = "v"
      listen = "127.0.0.1:80"
      routes = [{{ path = "/", pool = "p" }}]
      [[pools]]
      name = "p"
      {lines}
      "#
    );
    let config = Config::parse(&text).expect("a good config");
    let tls = limentin_tls::Tls::load(&config, None).expect("no TLS");
    Pools::new(&config, &tls, before, None, |_| None)
      .await
      .expect("pools")
  }

  fn pool(pools: &Pools) -> &Pool {
    pools
      .get(&Name::try_from("p").expect("a name"))
      .expect("the pool")
  }

  async fn take(pools: &Pools, headers: &HeaderMap) -> Result<Taken, NoServer> {
    take_after(pools, headers, &[]).await
  }

  /// For tests, whose servers all have a port.
  trait Port {
    fn port(&self) -> u16;
  }

  impl Port for Place {
    fn port(&self) -> u16 {
      self.ip().map_or(0, |address| address.port())
    }
  }

  fn place(port: u16) -> Place {
    Place::Ip(([10, 0, 0, 1], port).into())
  }

  async fn take_after(
    pools: &Pools,
    headers: &HeaderMap,
    tried: &[Place],
  ) -> Result<Taken, NoServer> {
    let ask = Ask {
      client: [1, 1, 1, 1].into(),
      path: "/",
      headers,
      tried,
      only: None,
      key: None,
      hash: None,
      scores: None,
    };
    pool(pools).take(&ask).await
  }

  /// The ports that `count` requests end up on, each one done before the next.
  async fn ports(pools: &Pools, count: usize) -> Vec<u16> {
    let mut ports = Vec::new();
    for _ in 0..count {
      let taken = take(pools, &HeaderMap::new()).await.expect("a server");
      ports.push(taken.server().address.port());
    }
    ports
  }

  fn cookies(value: &str) -> HeaderMap {
    let value = HeaderValue::from_str(value).expect("a value");
    HeaderMap::from_iter([(http::header::COOKIE, value)])
  }

  fn fail(pools: &Pools, port: u16) {
    for member in pool(pools).members().iter() {
      if member.address.port() == port {
        member.request_failed(&pool(pools).config.name, pool(pools).config.passive);
      }
    }
  }

  const GROUPS: &str = r#"
    passive = { failures = 1, pause_seconds = 60 }
    servers = ["10.0.0.1:1", "10.0.0.1:2", { address = "10.0.0.1:3", group = 1 }]
  "#;

  #[tokio::test]
  async fn a_backup_group_waits_until_it_is_needed() {
    let all = pools(GROUPS, None).await;
    assert_eq!(ports(&all, 4).await, [1, 2, 1, 2]);
    fail(&all, 1);
    assert_eq!(ports(&all, 2).await, [2, 2]);
    fail(&all, 2);
    assert_eq!(ports(&all, 2).await, [3, 3]);
    // Everybody failed lately: trying is better than giving up.
    fail(&all, 3);
    assert!(take(&all, &HeaderMap::new()).await.is_ok());
  }

  #[tokio::test]
  async fn the_next_group_joins_when_the_first_is_too_small() {
    let all = pools(&format!("min_available = 2\n{GROUPS}"), None).await;
    assert!(!ports(&all, 6).await.contains(&3));
    fail(&all, 1);
    let ports = ports(&all, 6).await;
    assert!(ports.contains(&2) && ports.contains(&3), "{ports:?}");
  }

  #[tokio::test]
  async fn a_server_that_failed_a_request_does_not_get_it_again() {
    let all = pools(GROUPS, None).await;
    let tried = [place(1), place(2)];
    let taken = take_after(&all, &HeaderMap::new(), &tried).await;
    assert_eq!(taken.expect("the backup").server().address.port(), 3);
  }

  #[tokio::test]
  async fn a_server_gets_no_more_than_its_limit() {
    let one = r#"servers = [{ address = "10.0.0.1:1", connections = 1 }]"#;
    let all = pools(one, None).await;
    let first = take(&all, &HeaderMap::new()).await.expect("a server");
    assert_eq!(
      take(&all, &HeaderMap::new()).await.err(),
      Some(NoServer::Busy)
    );
    drop(first);
    assert!(take(&all, &HeaderMap::new()).await.is_ok());
  }

  #[tokio::test]
  async fn a_queue_waits_for_a_place_but_not_forever_and_not_for_everybody() {
    let one = r#"
      queue = { length = 1, timeout_seconds = 1 }
      servers = [{ address = "10.0.0.1:1", connections = 1 }]
    "#;
    let all = Arc::new(pools(one, None).await);
    let first = take(&all, &HeaderMap::new()).await.expect("a server");
    let waiting = {
      let all = Arc::clone(&all);
      tokio::spawn(async move { take(&all, &HeaderMap::new()).await.map(drop) })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(pool(&all).status().waiting, 1);
    let start = Instant::now();
    assert_eq!(
      take(&all, &HeaderMap::new()).await.err(),
      Some(NoServer::Busy)
    );
    assert!(
      start.elapsed() < Duration::from_millis(500),
      "the queue is full"
    );
    drop(first);
    let served = timeout(Duration::from_millis(500), waiting).await;
    assert_eq!(served.expect("at once").expect("no panic"), Ok(()));

    let _first = take(&all, &HeaderMap::new()).await.expect("a server");
    assert_eq!(
      take(&all, &HeaderMap::new()).await.err(),
      Some(NoServer::Busy)
    );
    assert!(start.elapsed() > Duration::from_millis(900), "it waited");
    assert_eq!(pool(&all).status().waiting, 0);
  }

  const COOKIE: &str = r#"
    sticky = { by = "own-cookie" }
    passive = { failures = 1, pause_seconds = 60 }
    servers = ["10.0.0.1:1", "10.0.0.1:2"]
  "#;

  /// The part of the cookie that the client sends back.
  fn sent_back(taken: &Taken) -> HeaderMap {
    let cookie = taken.set_cookie.as_ref().expect("a cookie");
    let cookie = cookie.to_str().expect("text");
    cookies(cookie.split(';').next().expect("a pair"))
  }

  #[tokio::test]
  async fn a_cookie_brings_a_client_back_also_after_a_reload_and_while_draining() {
    let all = pools(COOKIE, None).await;
    let first = take(&all, &HeaderMap::new()).await.expect("a server");
    let headers = sent_back(&first);
    for _ in 0..3 {
      let again = take(&all, &headers).await.expect("a server");
      assert_eq!(again.server().address, first.server().address);
      assert_eq!(again.set_cookie, None);
    }
    let drain = COOKIE.replace(
      "\"10.0.0.1:1\"",
      "{ address = \"10.0.0.1:1\", state = \"drain\" }",
    );
    let all = pools(&drain, Some(&all)).await;
    let again = take(&all, &headers).await.expect("a server");
    assert_eq!(again.server().address.port(), 1);
    assert_eq!(ports(&all, 4).await, [2; 4], "nobody new");
    let all = pools(&drain.replace("drain", "offline"), Some(&all)).await;
    let moved = take(&all, &headers).await.expect("a server");
    assert_eq!(moved.server().address.port(), 2);
    assert!(moved.set_cookie.is_some());
  }

  #[tokio::test]
  async fn what_belongs_to_one_server_goes_nowhere_else() {
    let lines = "servers = [\"10.0.0.1:1\", { address = \"10.0.0.2:2\", connections = 1 }]";
    let all = pools(lines, None).await;
    let only = async |all: &Pools, only: &str| {
      let ask = Ask {
        client: [1, 1, 1, 1].into(),
        path: "/",
        headers: &HeaderMap::new(),
        tried: &[],
        only: Some(Place::Ip(only.parse().expect("an address"))),
        key: None,
        hash: None,
        scores: None,
      };
      pool(all).take(&ask).await
    };
    let (one, two) = ("10.0.0.1:1", "10.0.0.2:2");
    for _ in 0..3 {
      let taken = only(&all, two).await.expect("a server");
      assert_eq!(taken.server().address.port(), 2);
    }
    let _busy = only(&all, two).await.expect("a server");
    assert!(only(&all, two).await.is_ok(), "however busy it is");
    assert!(
      only(&all, "10.0.0.3:3").await.is_err(),
      "it isn't in the pool"
    );
    let one_as = |state: &str| {
      let server = format!("{{ address = \"{one}\", state = \"{state}\" }}");
      lines.replace(&format!("\"{one}\""), &server)
    };
    let all = pools(&one_as("drain"), Some(&all)).await;
    assert!(only(&all, one).await.is_ok(), "it keeps what it has");
    let all = pools(&one_as("offline"), Some(&all)).await;
    assert!(only(&all, one).await.is_err());
  }

  #[tokio::test]
  async fn a_made_up_cookie_is_ignored() {
    let all = pools(COOKIE, None).await;
    for value in ["limentin=10.0.0.1:2", "limentin=", "limentin"] {
      let taken = take(&all, &cookies(value)).await.expect("a server");
      assert!(taken.set_cookie.is_some(), "{value}");
    }
  }

  #[tokio::test]
  async fn a_client_whose_server_is_down_moves_or_is_refused() {
    let refuse = COOKIE.replace("\"own-cookie\"", "\"own-cookie\", refuse_when_down = true");
    for (lines, refused) in [(COOKIE, false), (refuse.as_str(), true)] {
      let all = pools(lines, None).await;
      let first = take(&all, &HeaderMap::new()).await.expect("a server");
      fail(&all, first.server().address.port());
      let again = take(&all, &sent_back(&first)).await;
      assert_eq!(again.err() == Some(NoServer::Down), refused, "{lines}");
    }
  }

  #[tokio::test]
  async fn learns_the_cookie_of_the_application() {
    let lines = r#"
      sticky = { by = "cookie:SESSION" }
      servers = ["10.0.0.1:1", "10.0.0.1:2"]
    "#;
    let all = pools(lines, None).await;
    let first = take(&all, &HeaderMap::new()).await.expect("a server");
    let answer = HeaderMap::from_iter([(
      http::header::SET_COOKIE,
      HeaderValue::from_static("SESSION=abc; Path=/"),
    )]);
    pool(&all).learn(&first, &answer);
    let all = pools(lines, Some(&all)).await;
    for _ in 0..3 {
      let again = take(&all, &cookies("SESSION=abc")).await.expect("a server");
      assert_eq!(again.server().address, first.server().address);
    }
  }

  #[tokio::test]
  async fn a_reload_keeps_what_is_known_about_a_server() {
    let all = pools(GROUPS, None).await;
    fail(&all, 1);
    let open = take(&all, &HeaderMap::new()).await.expect("a server");
    let more = GROUPS.replace("\"10.0.0.1:2\"", "\"10.0.0.1:2\", \"10.0.0.1:4\"");
    let new = pools(&more, Some(&all)).await;
    drop(all);
    let status = pool(&new).status();
    let states: Vec<_> = status.servers.iter().map(|server| server.state).collect();
    assert_eq!(states, ["paused", "up", "up", "up"]);
    let active: usize = status.servers.iter().map(|server| server.active).sum();
    assert_eq!(active, 1, "the open request still counts");
    drop(open);
    assert!(
      pool(&new)
        .status()
        .servers
        .iter()
        .all(|server| server.active == 0)
    );
  }

  #[tokio::test]
  async fn a_name_stands_for_its_addresses() {
    let all = pools(
      "servers = [\"localhost:7\", \"no-such-name.invalid:7\"]",
      None,
    )
    .await;
    let taken = take(&all, &HeaderMap::new()).await.expect("a server");
    let address = taken.server().address.ip().expect("an address");
    assert!(address.ip().is_loopback());
    let status = pool(&all).status();
    let last = status.servers.last().expect("a server");
    assert_eq!(
      (last.address.as_str(), last.state),
      ("no-such-name.invalid:7", "down")
    );
  }
}
