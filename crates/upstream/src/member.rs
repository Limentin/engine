use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use http::uri::Authority;
use limentin_base::{Name, Place, QuietLog, log};
use limentin_config::{Agent, Health, Passive, Server};
use tokio::task::AbortHandle;

use crate::agent::{self, Report};
use crate::balance::fingerprint;
use crate::check;
use crate::dial::Dial;
use crate::protect::Limit;
use crate::sticky::Secret;
use crate::vitals::{Change, Vitals};

/// One address of a pool, as one config describes it.
pub struct Member {
  /// For people: the address, and the name it came from.
  pub(crate) label: String,
  pub(crate) address: Place,
  pub(crate) server: Server,
  pub(crate) token: String,
  pub(crate) seed: u64,
  pub(crate) state: Arc<State>,
}

/// What a server is doing. It outlives the config: a reload changes nothing here.
pub struct State {
  pub active: AtomicUsize,
  /// A moving average, in microseconds.
  pub latency: AtomicU64,
  pub credit: AtomicI64,
  pub requests: AtomicU64,
  pub failures: AtomicU64,
  /// Found out by itself, for pools that ask for it.
  pub limit: Mutex<Limit>,
  vitals: Mutex<Vitals>,
  checks: Mutex<Option<(Health, Dial, Task)>>,
  /// What the server says about itself.
  report: Mutex<Report>,
  /// Every request can fail, so what goes wrong may not fill the log.
  pub(crate) troubles: QuietLog,
  agent: Mutex<Option<(Agent, Task)>>,
}

/// Ends its task when dropped.
pub struct Task(pub AbortHandle);

impl Drop for Task {
  fn drop(&mut self) {
    self.0.abort();
  }
}

/// A panic elsewhere doesn't make these small values wrong.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl State {
  pub fn new() -> Self {
    Self {
      active: AtomicUsize::new(0),
      latency: AtomicU64::new(0),
      credit: AtomicI64::new(0),
      requests: AtomicU64::new(0),
      failures: AtomicU64::new(0),
      limit: Mutex::new(Limit::new()),
      vitals: Mutex::new(Vitals::new(Instant::now())),
      checks: Mutex::new(None),
      report: Mutex::default(),
      troubles: QuietLog::default(),
      agent: Mutex::new(None),
    }
  }

  pub fn report(&self) -> MutexGuard<'_, Report> {
    lock(&self.report)
  }

  pub fn vitals(&self) -> MutexGuard<'_, Vitals> {
    lock(&self.vitals)
  }

  /// Takes a place, unless all of them are taken.
  pub fn enter(&self, most: Option<usize>) -> bool {
    self
      .active
      .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
        most.is_none_or(|most| active < most).then_some(active + 1)
      })
      .is_ok()
  }

  pub fn answered_in(&self, time: Duration) {
    let time = u64::try_from(time.as_micros()).unwrap_or(u64::MAX);
    let _ = self
      .latency
      .try_update(Ordering::Relaxed, Ordering::Relaxed, |before| {
        Some(match before {
          0 => time,
          _ => (before / 8).saturating_mul(7).saturating_add(time / 8),
        })
      });
  }
}

impl Member {
  pub(crate) fn new(
    pool: &Name,
    server: &Server,
    address: Place,
    secret: &Secret,
    state: Arc<State>,
  ) -> Self {
    let text = address.to_string();
    Self {
      label: if server.address.place().is_some() {
        text.clone()
      } else {
        format!("{} ({text})", server.address)
      },
      address,
      server: server.clone(),
      token: secret.token(pool, address),
      seed: fingerprint(text.as_bytes()),
      state,
    }
  }

  /// Checks go on as they are if the config didn't change them. Otherwise they start again.
  pub(crate) fn check_with(self: &Arc<Self>, pool: &Name, health: Option<&Health>, dial: &Dial) {
    let mut checks = lock(&self.state.checks);
    let same = match (checks.as_ref(), health) {
      (None, None) => true,
      (Some((before, dialed, _)), Some(health)) => before == health && dialed.is_like(dial),
      _ => false,
    };
    if same {
      return;
    }
    self.state.vitals().forget_checks();
    *checks = health.map(|health| {
      // The task must not keep a server alive that no config names any more.
      let state = Arc::downgrade(&self.state);
      let line = format!("pool {pool}: {}", self.label);
      let task = tokio::spawn(check_again_and_again(
        state,
        dial.clone(),
        self.address,
        self.host(),
        health.clone(),
        line,
      ));
      (health.clone(), dial.clone(), Task(task.abort_handle()))
    });
  }

  /// The same for the program that says how the server is doing.
  pub(crate) fn ask_agent(&self, pool: &Name, agent: Option<Agent>) {
    // The config refuses an agent next to a Unix socket.
    let place = self.address.ip().map(|address| address.ip());
    let mut running = lock(&self.state.agent);
    if running.as_ref().map(|(agent, _)| *agent) == agent {
      return;
    }
    *self.state.report() = Report::default();
    *running = agent.zip(place).map(|(agent, place)| {
      let state = Arc::downgrade(&self.state);
      let line = format!("pool {pool}: {}", self.label);
      let address = SocketAddr::new(place, agent.port);
      let task = tokio::spawn(agent::ask_again_and_again(state, address, agent, line));
      (agent, Task(task.abort_handle()))
    });
  }

  fn host(&self) -> Authority {
    self.server.address.authority()
  }

  pub(crate) fn request_failed(&self, pool: &Name, passive: Passive) {
    self.state.failures.fetch_add(1, Ordering::Relaxed);
    let change = self.state.vitals().request_failed(passive, Instant::now());
    if change.is_some() {
      log(&format!(
        "pool {pool}: {} failed {} requests in a row, it gets a pause of {} s",
        self.label,
        passive.failures,
        passive.pause.as_secs()
      ));
    }
  }
}

async fn check_again_and_again(
  state: Weak<State>,
  dial: Dial,
  address: Place,
  host: Authority,
  health: Health,
  line: String,
) {
  loop {
    let result = check::check(&dial, address, &host, &health).await;
    let Some(state) = state.upgrade() else {
      return;
    };
    let change = state.vitals().check_done(result, &health, Instant::now());
    drop(state);
    match change {
      Some(Change::Down(reason)) => log(&format!("{line} is down: {reason}")),
      Some(Change::Up) => log(&format!("{line} is up")),
      Some(Change::Paused) | None => {}
    }
    // A little uneven, so that many gateways don't all ask at the same moment.
    let uneven = 0.9 + fastrand::f64() * 0.2;
    tokio::time::sleep(health.interval.mul_f64(uneven)).await;
  }
}
