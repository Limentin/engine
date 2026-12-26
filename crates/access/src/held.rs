use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// After a failure, nobody asks again before this time is over.
const PAUSE: Duration = Duration::from_secs(10);

/// Something that comes from elsewhere and has to be fetched again from time to time. Only one
/// fetches it, however many wait.
pub struct Held<T> {
  state: Mutex<State<T>>,
  one: tokio::sync::Mutex<()>,
  /// How long the old one is good enough when there is no new one.
  spare: Duration,
}

struct State<T> {
  value: Option<(T, Instant)>,
  /// The last try, and what went wrong.
  failed: Option<(Instant, String)>,
  asked: Option<Instant>,
}

impl<T: Clone + Send + 'static> Held<T> {
  pub fn new(spare: Duration) -> Self {
    Self {
      state: Mutex::new(State {
        value: None,
        failed: None,
        asked: None,
      }),
      one: tokio::sync::Mutex::new(()),
      spare,
    }
  }

  fn state(&self) -> MutexGuard<'_, State<T>> {
    self.state.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// The value, if it is still good, and whether it is time for a new one.
  fn look(&self, now: Instant) -> (Option<T>, bool) {
    let state = self.state();
    let Some((value, until)) = &state.value else {
      return (None, true);
    };
    let is_old = now >= *until;
    let is_good = now < *until + self.spare;
    (is_good.then(|| value.clone()), is_old)
  }

  /// Nobody has asked for a new one lately.
  pub fn may_ask(&self) -> bool {
    let asked = self.state().asked;
    asked.is_none_or(|asked| asked.elapsed() > PAUSE)
  }

  /// The value. `fetch` gets a new one, and says how long it is good. While an old one still does,
  /// nobody waits for that.
  pub async fn get<F>(self: &Arc<Self>, fetch: F) -> Result<T, String>
  where
    F: Future<Output = Result<(T, Duration), String>> + Send + 'static,
  {
    match self.look(Instant::now()) {
      (Some(value), false) => Ok(value),
      (Some(value), true) => {
        if self.may_ask() && self.one.try_lock().is_ok() {
          let held = Arc::clone(self);
          tokio::spawn(async move { held.renew(fetch, false).await });
        }
        Ok(value)
      }
      (None, _) => self.renew(fetch, false).await,
    }
  }

  /// Fetches a new one, unless somebody did just now.
  pub async fn renew<F>(&self, fetch: F, even_if_good: bool) -> Result<T, String>
  where
    F: Future<Output = Result<(T, Duration), String>> + Send,
  {
    let came = Instant::now();
    let _one = self.one.lock().await;
    {
      let state = self.state();
      let since = state.asked.filter(|asked| *asked >= came);
      if let Some((value, until)) = &state.value
        && (since.is_some() || (!even_if_good && Instant::now() < *until))
      {
        return Ok(value.clone());
      }
      if let Some((at, error)) = &state.failed
        && at.elapsed() < PAUSE
      {
        return Err(error.clone());
      }
    }
    self.state().asked = Some(Instant::now());
    let result = fetch.await;
    let mut state = self.state();
    // Those who came while it was on its way have it too.
    state.asked = Some(Instant::now());
    match result {
      Ok((value, good)) => {
        state.value = Some((value.clone(), Instant::now() + good));
        state.failed = None;
        Ok(value)
      }
      Err(error) => {
        state.failed = Some((Instant::now(), error.clone()));
        Err(error)
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use std::sync::atomic::{AtomicU32, Ordering};

  use super::*;

  #[tokio::test]
  async fn only_one_fetches_for_all_who_wait() {
    let held = Arc::new(Held::new(Duration::from_secs(60)));
    let count = Arc::new(AtomicU32::new(0));
    let fetch = |good: Duration| {
      let count = Arc::clone(&count);
      async move {
        let number = count.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(20)).await;
        Ok((number, good))
      }
    };
    let hour = Duration::from_secs(3600);
    let all = (0..50).map(|_| {
      let (held, fetch) = (Arc::clone(&held), fetch(hour));
      tokio::spawn(async move { held.get(fetch).await })
    });
    for one in all.collect::<Vec<_>>() {
      assert_eq!(one.await.expect("a task"), Ok(0));
    }
    assert_eq!(count.load(Ordering::Relaxed), 1);
    assert_eq!(held.renew(fetch(Duration::ZERO), true).await, Ok(1));
    // It is old now, but still does.
    assert_eq!(held.get(fetch(hour)).await, Ok(1));
  }

  #[tokio::test]
  async fn a_failure_isnt_tried_again_at_once() {
    let held: Arc<Held<u32>> = Arc::new(Held::new(Duration::ZERO));
    let fail = async { Err("gone".to_owned()) };
    assert_eq!(held.get(fail).await, Err("gone".to_owned()));
    let good = async { Ok((1, Duration::from_secs(1))) };
    assert_eq!(held.get(good).await, Err("gone".to_owned()));
  }
}
