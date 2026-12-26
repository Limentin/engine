//! How much of its tokens or its money somebody has used up.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use limentin_base::{Name, Tally};
use limentin_config::{Budget, Most};
use limentin_limits::Keys;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// People, keys or whatever a budget is for. Anybody could come with a new name.
const MOST_KEYS: usize = 100_000;
/// In seconds. No period is longer.
const LONGEST: u64 = 31 * 24 * 60 * 60;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Used {
  /// The start of the period, in seconds since 1970.
  start: u64,
  used: Tally,
  /// What requests that are running will take, as far as that can be known.
  expected: u64,
}

#[derive(Default)]
pub struct Budgets {
  all: Mutex<HashMap<String, Arc<Keys<Used>>>>,
  /// Whose count the other gateways don't know yet, if there are any.
  unsaid: Mutex<Option<HashSet<(String, String)>>>,
}

/// How far a gateway is with the budget of somebody.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BudgetNews {
  budget: String,
  key: String,
  start: u64,
  whose: String,
  count: u64,
}

/// What a request may take from a budget. It has to be given back in any case.
#[derive(Debug)]
pub struct Place {
  budget: String,
  key: String,
  start: u64,
  expected: u64,
  most: Most,
}

/// Why somebody can't ask now.
#[derive(Debug)]
pub struct UsedUp {
  pub budget: Name,
  pub seconds: u64,
}

/// Tokens and money are never compared, also after a change of the config.
fn name_of(budget: &Budget) -> String {
  match budget.most {
    Most::Tokens(_) => format!("{}:tokens", budget.name),
    Most::Cost(_) => format!("{}:cost", budget.name),
  }
}

impl Budgets {
  /// # Errors
  /// When the file is something else.
  pub fn load(file: Option<&Path>) -> Result<Self, String> {
    let Some(file) = file else {
      return Ok(Self::default());
    };
    let text = match std::fs::read_to_string(file) {
      Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
      Err(error) => return Err(format!("{}: {error}", file.display())),
      Ok(text) => text,
    };
    let read: HashMap<String, HashMap<String, (u64, u64)>> = serde_json::from_str(&text)
      .map_err(|_| format!("{}: this is no usage of ours", file.display()))?;
    let mut all = HashMap::new();
    for (budget, users) in read {
      let keys = Keys::new(MOST_KEYS);
      for (key, (start, used)) in users {
        let new = || Used {
          start,
          used: Tally::new(used),
          expected: 0,
        };
        keys.with(&key, Instant::now(), new, |_, _| false, |_| ());
      }
      all.insert(budget, Arc::new(keys));
    }
    Ok(Self {
      all: Mutex::new(all),
      unsaid: Mutex::default(),
    })
  }

  /// Makes room for the budgets of a new config.
  pub fn prepare(&self, budgets: &[Budget]) {
    let mut all = self.all();
    for budget in budgets {
      let new = || Arc::new(Keys::new(MOST_KEYS));
      all.entry(name_of(budget)).or_insert_with(new);
    }
  }

  fn all(&self) -> MutexGuard<'_, HashMap<String, Arc<Keys<Used>>>> {
    self.all.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// The same as text, for the file.
  #[must_use]
  pub fn write(&self, now: SystemTime) -> String {
    let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let now = now.as_secs();
    let all = self.all();
    let budgets = all.iter().map(|(budget, keys)| {
      let mut users = serde_json::Map::new();
      keys.each(|key, used| {
        if used.used.own() == 0 || used.start.saturating_add(LONGEST) < now {
          return;
        }
        users.insert(
          key.to_owned(),
          Value::from(vec![used.start, used.used.own()]),
        );
      });
      (budget.clone(), Value::Object(users))
    });
    Value::Object(budgets.collect()).to_string()
  }

  fn change<R>(
    &self,
    budget: &str,
    key: &str,
    start: u64,
    work: impl FnOnce(&mut Used) -> R,
  ) -> Option<R> {
    // Whoever used little loses the least when there is no room.
    let may_go =
      |used: &Used, _: Duration| used.start < start || used.used.sum() + used.expected == 0;
    let keys = Arc::clone(self.all().get(budget)?);
    keys.with(key, Instant::now(), Used::default, may_go, |used| {
      // A request can end after the period in which it began.
      if used.start < start {
        *used = Used {
          start,
          ..Used::default()
        };
      }
      work(used)
    })
  }

  /// # Errors
  /// When nothing is left.
  pub fn enter(
    &self,
    budget: &Budget,
    key: String,
    expected: u64,
    now: SystemTime,
  ) -> Result<Place, UsedUp> {
    let (start, end) = budget.per.around(now);
    let (Most::Tokens(most) | Most::Cost(most)) = budget.most;
    let name = name_of(budget);
    let is_over = self.change(&name, &key, start, |used| {
      let is_over = used.used.sum().saturating_add(used.expected) >= most;
      if !is_over {
        used.expected = used.expected.saturating_add(expected);
      }
      is_over
    });
    if is_over.unwrap_or(false) {
      let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
      return Err(UsedUp {
        budget: budget.name.clone(),
        seconds: end.saturating_sub(now.as_secs()).max(1),
      });
    }
    Ok(Place {
      budget: name,
      key,
      start,
      expected,
      most: budget.most,
    })
  }

  /// `cost` in millionths.
  pub fn leave(&self, place: &Place, tokens: u64, cost: u64) {
    let took = match place.most {
      Most::Tokens(_) => tokens,
      Most::Cost(_) => cost,
    };
    self.change(&place.budget, &place.key, place.start, |used| {
      if used.start == place.start {
        used.expected = used.expected.saturating_sub(place.expected);
      }
      used.used.add(took);
    });
    let mut unsaid = self.unsaid.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(unsaid) = unsaid.as_mut().filter(|unsaid| unsaid.len() < MOST_KEYS) {
      unsaid.insert((place.budget.clone(), place.key.clone()));
    }
  }

  /// What the other gateways don't know yet, or everything. `me` is the name of this one.
  #[must_use]
  pub fn news(&self, me: &Name, everything: bool) -> Vec<BudgetNews> {
    let mut news = Vec::new();
    let mut say = |budget: &str, key: &str, used: &Used| {
      let of_all = used.used.all(me).into_iter();
      let of_all = of_all.filter(|(whose, count)| *count > 0 && (everything || whose == me));
      news.extend(of_all.map(|(whose, count)| BudgetNews {
        budget: budget.to_owned(),
        key: key.to_owned(),
        start: used.start,
        whose: whose.to_string(),
        count,
      }));
    };
    if everything {
      let all: Vec<_> = {
        let all = self.all();
        all
          .iter()
          .map(|(name, keys)| (name.clone(), Arc::clone(keys)))
          .collect()
      };
      for (budget, keys) in all {
        keys.each(|key, used| say(&budget, key, used));
      }
      return news;
    }
    let unsaid = {
      let mut unsaid = self.unsaid.lock().unwrap_or_else(PoisonError::into_inner);
      unsaid.replace(HashSet::new()).unwrap_or_default()
    };
    for (budget, key) in unsaid {
      let keys = self.all().get(&budget).map(Arc::clone);
      if let Some(keys) = keys {
        keys.look(&key, |used| say(&budget, &key, used));
      }
    }
    news
  }

  /// Hears from another gateway.
  pub fn hear(&self, me: &Name, news: &BudgetNews) {
    let Ok(whose) = Name::try_from(news.whose.as_str()) else {
      return;
    };
    self.change(&news.budget, &news.key, news.start, |used| {
      if used.start == news.start {
        used.used.hear(me, &whose, news.count);
      }
    });
  }
}

#[cfg(test)]
mod tests {
  use limentin_config::{Period, Template};

  use super::*;

  fn budget(most: Most) -> Budget {
    Budget {
      name: Name::try_from("each").expect("a name"),
      by: Template::parse("${user}").expect("a template"),
      when: None,
      most,
      per: Period::Hour,
    }
  }

  fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
  }

  fn used(all: &Budgets, budget: &Budget, key: &str, now: SystemTime) -> u64 {
    let start = budget.per.around(now).0;
    let keys = all.all().get(&name_of(budget)).cloned();
    let used = keys.and_then(|keys| keys.look(key, |used| used.clone()));
    used
      .filter(|used| used.start == start)
      .map_or(0, |used| used.used.sum())
  }

  fn budgets(budget: &Budget) -> Budgets {
    let all = Budgets::default();
    all.prepare(std::slice::from_ref(budget));
    all
  }

  #[test]
  fn a_budget_ends_and_comes_back_with_the_next_period() {
    let hour = budget(Most::Tokens(100));
    let all = budgets(&hour);
    let enter = |who: &str, now| all.enter(&hour, who.to_owned(), 10, at(now));
    let first = enter("ann", 7200).expect("a place");
    all.leave(&first, 99, 5);
    let second = enter("ann", 7201).expect("a place");
    // It is still running, and what it needs is counted already.
    let refused = enter("ann", 7300).expect_err("too much");
    assert_eq!(refused.seconds, 3500);
    assert!(enter("bob", 7300).is_ok());
    all.leave(&second, 0, 0);
    assert!(enter("ann", 7300).is_ok(), "one token is left");
    assert!(enter("ann", 10_800).is_ok());
    // It began in the hour before, and is paid for in this one.
    all.leave(&first, 1000, 0);
    assert_eq!(used(&all, &hour, "ann", at(10_800)), 1000);
  }

  #[test]
  fn money_is_counted_as_money() {
    let hour = budget(Most::Cost(1000));
    let all = budgets(&hour);
    let place = all
      .enter(&hour, "ann".to_owned(), 0, at(0))
      .expect("a place");
    all.leave(&place, 1_000_000, 999);
    assert!(all.enter(&hour, "ann".to_owned(), 0, at(0)).is_ok());
    all.leave(&place, 1, 1);
    assert!(all.enter(&hour, "ann".to_owned(), 0, at(0)).is_err());
  }

  #[test]
  fn a_restart_forgets_nothing() {
    let day = budget(Most::Tokens(100));
    let all = budgets(&day);
    let place = all
      .enter(&day, "ann \"x\"".to_owned(), 5, at(0))
      .expect("a place");
    all.leave(&place, 100, 0);
    let folder = std::env::temp_dir().join(format!("limentin-budget-{}", std::process::id()));
    std::fs::write(&folder, all.write(at(0))).expect("a file");
    let again = Budgets::load(Some(&folder)).expect("a usage");
    assert_eq!(used(&again, &day, "ann \"x\"", at(5)), 100);
    std::fs::write(&folder, "[]").expect("a file");
    assert!(Budgets::load(Some(&folder)).is_err());
    std::fs::remove_file(&folder).expect("it was there");
  }
}
