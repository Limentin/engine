use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use http::StatusCode;
use limentin_base::{Name, QuietLog};
use limentin_config::{Limiter, Rate, Template};
use limentin_expression::{Facts, Found};

use crate::keys::{Keys, Unsaid};

/// The limiters of a config, each with what its keys have used.
#[derive(Default)]
pub struct Limiters(HashMap<Name, Arc<One>>);

struct One {
  settings: Limiter,
  keys: Keys<Used>,
  refused: AtomicU64,
  unsaid: Unsaid,
}

struct Used {
  /// How far ahead of the allowed rate this key is: the moment at which it has nothing used.
  empty_at: Instant,
  active: usize,
  /// The same for the bytes of answers.
  bytes_empty_at: Instant,
  /// Requests that the other gateways don't know of yet.
  unsaid: u32,
}

/// Why a request can't pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Refused {
  pub status: StatusCode,
  /// When it is worth trying again, if that is known.
  pub again_in: Option<Duration>,
  /// It passes anyway, and somebody should say so.
  pub dry_run: bool,
}

/// A request that passed. Dropping it makes room for another one.
#[must_use]
pub struct Pass {
  one: Arc<One>,
  key: String,
  counted: bool,
}

/// How fast an answer may go.
#[derive(Clone)]
pub struct Speed {
  one: Arc<One>,
  key: String,
  bytes_per_second: u64,
}

impl Limiters {
  /// A limiter with the same settings as before keeps what it knows.
  #[must_use]
  pub fn new(limiters: &[Limiter], before: Option<&Self>) -> Self {
    let one = |settings: &Limiter| {
      let known = before
        .and_then(|before| before.0.get(&settings.name))
        .filter(|one| one.settings == *settings);
      let one = known.map_or_else(
        || {
          Arc::new(One {
            settings: settings.clone(),
            keys: Keys::new(settings.entries),
            refused: AtomicU64::new(0),
            unsaid: Unsaid::default(),
          })
        },
        Arc::clone,
      );
      (settings.name.clone(), one)
    };
    Self(limiters.iter().map(one).collect())
  }

  /// What tells the keys of a limiter apart.
  #[must_use]
  pub fn key(&self, name: &Name) -> Option<&Template> {
    self.0.get(name).map(|one| &one.settings.by)
  }

  /// Requests that each limiter refused, or would have refused.
  pub fn refused(&self) -> impl Iterator<Item = (&Name, u64)> {
    let count = |one: &Arc<One>| one.refused.load(Ordering::Relaxed);
    self.0.iter().map(move |(name, one)| (name, count(one)))
  }

  /// From now on, it remembers what `news` has to say.
  pub fn share(&self) {
    self.0.values().for_each(|one| one.unsaid.start());
  }

  /// What passed since the last time, for the other gateways: limiter, key and count.
  #[must_use]
  pub fn news(&self) -> Vec<(Name, String, u32)> {
    let mut news = Vec::new();
    for (name, one) in &self.0 {
      for key in one.unsaid.take() {
        let count = one
          .keys
          .change(&key, |used| std::mem::take(&mut used.unsaid));
        let count = count.filter(|count| *count > 0);
        news.extend(count.map(|count| (name.clone(), key, count)));
      }
    }
    news
  }

  /// Another gateway let so many requests pass.
  pub fn hear(&self, name: &Name, key: &str, count: u32, now: Instant) {
    let one = self.0.get(name);
    if let Some((one, rate)) = one.and_then(|one| Some((one, one.settings.rate?))) {
      one.with(key, now, |used| used.took(rate, count, now));
    }
  }

  /// Lets a request pass, or not. `None` when there is nothing to limit. Even with a refusal in a
  /// dry run, the pass has to be kept until the answer is through.
  #[must_use]
  pub fn enter(&self, name: &Name, key: &str, now: Instant) -> Option<(Result<(), Refused>, Pass)> {
    // An empty key is how a table makes an exception.
    let one = self.0.get(name).filter(|_| !key.is_empty())?;
    let settings = &one.settings;
    let may_enter = one.with(key, now, |used| {
      if settings.concurrent.is_some_and(|most| used.active >= most) {
        return Err(None);
      }
      if let Some(rate) = settings.rate {
        used.take(rate, now).map_err(Some)?;
        one.unsaid.count(key, &mut used.unsaid);
      }
      used.active += 1;
      Ok(())
    })?;
    let mut pass = Pass {
      one: Arc::clone(one),
      key: key.to_owned(),
      counted: true,
    };
    let result = may_enter.map_err(|again_in| {
      one.refused.fetch_add(1, Ordering::Relaxed);
      pass.counted = false;
      Refused {
        status: settings.status,
        again_in,
        dry_run: settings.dry_run,
      }
    });
    Some((result, pass))
  }
}

impl One {
  fn with<R>(&self, key: &str, now: Instant, work: impl FnOnce(&mut Used) -> R) -> Option<R> {
    let new = || Used {
      empty_at: now,
      active: 0,
      bytes_empty_at: now,
      unsaid: 0,
    };
    let may_go = |used: &Used, _| used.active == 0 && used.empty_at <= now;
    self.keys.with(key, now, new, may_go, work)
  }
}

impl Used {
  /// Everything for one period, and the burst on top, may come at once. Says how long to wait
  /// otherwise.
  fn take(&mut self, rate: Rate, now: Instant) -> Result<(), Duration> {
    let each = rate.per / rate.requests.max(1);
    let most = each * rate.requests.saturating_add(rate.burst);
    let ahead = self.empty_at.saturating_duration_since(now) + each;
    if ahead > most {
      return Err(ahead - most);
    }
    self.empty_at = now + ahead;
    Ok(())
  }

  /// Requests that passed elsewhere can't be refused any more, but nobody waits longer for them than
  /// until everything is used up.
  fn took(&mut self, rate: Rate, count: u32, now: Instant) {
    let each = rate.per / rate.requests.max(1);
    let most = each * rate.requests.saturating_add(rate.burst);
    let ahead = self.empty_at.saturating_duration_since(now);
    let more = each.checked_mul(count).unwrap_or(most);
    self.empty_at = self
      .empty_at
      .max(now + ahead.saturating_add(more).min(most));
  }
}

impl Pass {
  /// The limit for its answer, shared by all requests with the same key.
  #[must_use]
  pub fn speed(&self) -> Option<Speed> {
    let bytes_per_second = self.one.settings.bytes_per_second?;
    (!self.one.settings.dry_run).then(|| Speed {
      one: Arc::clone(&self.one),
      key: self.key.clone(),
      bytes_per_second,
    })
  }
}

impl Drop for Pass {
  fn drop(&mut self) {
    if self.counted {
      let leave = |used: &mut Used| used.active = used.active.saturating_sub(1);
      self.one.with(&self.key, Instant::now(), leave);
    }
  }
}

impl Speed {
  /// Says how long to wait after sending this many bytes.
  #[must_use]
  pub fn sent(&self, bytes: usize, now: Instant) -> Duration {
    let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
    let nanoseconds = u128::from(bytes) * 1_000_000_000 / u128::from(self.bytes_per_second.max(1));
    let time = Duration::from_nanos(u64::try_from(nanoseconds).unwrap_or(u64::MAX));
    let wait = self.one.with(&self.key, now, |used| {
      let ahead = used.bytes_empty_at.saturating_duration_since(now);
      used.bytes_empty_at = now + ahead.saturating_add(time).min(LONGEST);
      ahead + time
    });
    wait.unwrap_or_default().min(LONGEST)
  }
}

const LONGEST: Duration = Duration::from_secs(60);

static DRY_RUNS: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// What a connection has to keep of its limiters while it lasts.
#[derive(Default)]
pub struct Passes {
  passes: Vec<Pass>,
  speeds: Vec<Speed>,
}

impl Passes {
  /// Asks one more limiter, which finds its key in `facts`.
  ///
  /// # Errors
  /// When it refuses.
  pub fn ask(
    &mut self,
    limiters: &Limiters,
    name: &Name,
    facts: &impl Facts,
  ) -> Result<(), StatusCode> {
    let Some(by) = limiters.key(name) else {
      return Ok(());
    };
    let key = by.fill(facts, &Found::default()).into_owned();
    let Some((result, pass)) = limiters.enter(name, &key, Instant::now()) else {
      return Ok(());
    };
    match result {
      Err(refused) if !refused.dry_run => return Err(refused.status),
      Err(_) => DRY_RUNS.log(&format!("limiter {name} would refuse {key:?}")),
      Ok(()) => {}
    }
    self.speeds.extend(pass.speed());
    self.passes.push(pass);
    Ok(())
  }

  /// How long to wait after the client got this many bytes.
  #[must_use]
  pub fn pace(&self, bytes: usize) -> Duration {
    let now = Instant::now();
    let waits = self.speeds.iter().map(|speed| speed.sent(bytes, now));
    waits.max().unwrap_or_default()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn limiters(change: impl FnOnce(&mut Limiter)) -> (Limiters, Name) {
    let name = Name::try_from("each").expect("a name");
    let mut settings = Limiter {
      name: name.clone(),
      by: Template::parse("${client}").expect("a template"),
      rate: None,
      concurrent: None,
      bytes_per_second: None,
      status: StatusCode::TOO_MANY_REQUESTS,
      dry_run: false,
      entries: 1000,
    };
    change(&mut settings);
    (Limiters::new(&[settings], None), name)
  }

  #[test]
  fn a_period_and_a_burst_may_come_at_once_and_then_the_rate_counts() {
    let (all, name) = limiters(|one| {
      one.rate = Some(Rate {
        requests: 10,
        per: Duration::from_secs(1),
        burst: 5,
      });
    });
    let start = Instant::now();
    let come = |key: &str, count: u32, now| {
      (0..count)
        .filter(|_| {
          all
            .enter(&name, key, now)
            .is_none_or(|(result, _)| result.is_ok())
        })
        .count()
    };
    assert_eq!(come("a", 30, start), 15);
    assert_eq!(come("b", 30, start), 15, "each key has its own");
    assert_eq!(come("", 30, start), 30, "an exception");
    let (refused, _pass) = all.enter(&name, "a", start).expect("a limit");
    let refused = refused.expect_err("too fast");
    assert_eq!(refused.again_in, Some(Duration::from_millis(100)));
    assert_eq!(come("a", 30, start + Duration::from_millis(500)), 5);
    assert_eq!(come("a", 30, start + Duration::from_secs(100)), 15);
  }

  #[test]
  fn counts_requests_at_the_same_time() {
    let (all, name) = limiters(|one| one.concurrent = Some(2));
    let now = Instant::now();
    let enter = || all.enter(&name, "a", now).expect("a limit");
    let (first, second, third) = (enter(), enter(), enter());
    assert!(first.0.is_ok() && second.0.is_ok() && third.0.is_err());
    drop(third);
    assert!(enter().0.is_err(), "a refused one frees nothing");
    drop(first);
    assert!(enter().0.is_ok());
    assert_eq!(all.refused().map(|(_, count)| count).sum::<u64>(), 2);
  }

  #[test]
  fn all_answers_of_a_key_share_its_speed() {
    let (all, name) = limiters(|one| one.bytes_per_second = Some(1000));
    let now = Instant::now();
    let (_, one) = all.enter(&name, "a", now).expect("a limit");
    let (_, other) = all.enter(&name, "a", now).expect("a limit");
    let sent = |pass: &Pass| pass.speed().expect("a speed").sent(500, now);
    assert_eq!(sent(&one), Duration::from_millis(500));
    assert_eq!(sent(&other), Duration::from_secs(1));
  }

  #[test]
  fn two_gateways_limit_together() {
    let limit = |one: &mut Limiter| {
      one.rate = Some(Rate {
        requests: 10,
        per: Duration::from_secs(1),
        burst: 0,
      });
    };
    let ((one, name), (other, _)) = (limiters(limit), limiters(limit));
    one.share();
    let now = Instant::now();
    let come = |to: &Limiters, count: u32, now| {
      let enter = |_: &u32| {
        let entered = to.enter(&name, "a", now);
        entered.is_some_and(|(result, _)| result.is_ok())
      };
      (0..count).filter(enter).count()
    };
    assert_eq!(come(&one, 7, now), 7);
    let news = one.news();
    assert_eq!(news, [(name.clone(), "a".to_owned(), 7)]);
    other.hear(&name, "a", 7, now);
    assert_eq!(come(&other, 10, now), 3);
    // However much passed elsewhere, nobody waits longer than for the usual time.
    other.hear(&name, "a", 1000, now);
    assert_eq!(come(&other, 10, now), 0);
    assert_eq!(come(&other, 20, now + Duration::from_secs(1)), 10);
    assert!(one.news().is_empty() && other.news().is_empty());
  }
}
