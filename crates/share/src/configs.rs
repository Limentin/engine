//! A change of the config: first every gateway says whether it could use it, then all take it. If
//! one can't after all, all go back.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use limentin_base::Name;

use crate::said::{Answer, News, Question, Version};
use crate::{Open, Share};

/// Reading files and trying plugins takes a moment.
const PREPARE: Duration = Duration::from_secs(20);
const TAKE: Duration = Duration::from_secs(20);

pub type Doing<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Whoever applies configs on this gateway.
pub trait Configs: Send + Sync {
  /// The one in use.
  fn now(&self) -> Version;

  /// Whether this gateway could use it: `Done`, `Busy` or `No`. After `Done`, no other change
  /// begins here until `take` or `forget`, or for a while.
  fn prepare<'a>(&'a self, by: &'a Name, new: Version) -> Doing<'a, Answer>;

  /// Uses it, only on this gateway.
  fn take<'a>(&'a self, by: &'a Name, new: Version) -> Doing<'a, Result<(), String>>;

  fn forget(&self, by: &Name);

  /// Another gateway uses this one, and all have to use the same.
  fn meet<'a>(&'a self, from: &'a Name, theirs: Version) -> Doing<'a, ()>;

  /// Writes the config into the file of this gateway.
  fn save_here(&self) -> Doing<'_, Result<(), String>>;
}

/// Why a change isn't made.
#[derive(Debug, Eq, PartialEq)]
pub enum NotEverywhere {
  /// Another change is under way somewhere.
  Busy,
  No(String),
}

/// A change that all who are here could make.
pub struct Changing<'a> {
  share: &'a Share,
  open: Open,
  is_taken: bool,
}

impl Share {
  /// Asks all others whether they could use this config. `None` when each has its own.
  ///
  /// # Errors
  /// Says who can't use it, and why.
  pub async fn prepare(&self, new: &Version) -> Result<Option<Changing<'_>>, NotEverywhere> {
    let Some(open) = self.open().filter(|open| open.config.same_config) else {
      return Ok(None);
    };
    let changing = Changing {
      share: self,
      open,
      is_taken: false,
    };
    let question = Question::Prepare(new.clone());
    let answers = self.ask_all(&changing.open, &question, PREPARE).await;
    let mut wrong = Vec::new();
    let mut is_busy = false;
    for (name, answer) in answers {
      match answer {
        Answer::Busy => is_busy = true,
        Answer::No(why) => wrong.push(format!("{name} can't use it: {why}")),
        Answer::Done | Answer::News(_) => {}
      }
    }
    // Dropping it lets the others go on.
    if !wrong.is_empty() {
      return Err(NotEverywhere::No(wrong.join("; ")));
    }
    if is_busy {
      return Err(NotEverywhere::Busy);
    }
    Ok(Some(changing))
  }

  /// Writes the config into the files of the others. Says what went wrong.
  pub async fn save_everywhere(&self) -> Result<(), String> {
    let Some(open) = self.open().filter(|open| open.config.same_config) else {
      return Ok(());
    };
    let answers = self.ask_all(&open, &Question::Save, TAKE).await;
    refusals(answers)
  }

  /// Those who should be here and aren't.
  fn missing(open: &Open) -> Vec<String> {
    let all = open.cluster.status().into_iter();
    let gone = all.filter(|member| !member.is_here);
    gone.map(|member| member.name).collect()
  }
}

fn refusals(answers: Vec<(Name, Answer)>) -> Result<(), String> {
  let wrong = answers
    .into_iter()
    .filter_map(|(name, answer)| match answer {
      Answer::No(why) => Some(format!("{name}: {why}")),
      _ => None,
    });
  let wrong: Vec<_> = wrong.collect();
  if wrong.is_empty() {
    Ok(())
  } else {
    Err(wrong.join("; "))
  }
}

impl Changing<'_> {
  /// All take it. Returns who will only get it on coming back.
  ///
  /// # Errors
  /// Says who couldn't. Then this gateway has to go back to `before`, as the others already did.
  pub async fn take(mut self, new: &Version, before: &Version) -> Result<Vec<String>, String> {
    self.is_taken = true;
    let question = Question::Take(new.clone());
    let answers = self.share.ask_all(&self.open, &question, TAKE).await;
    let taken = refusals(answers);
    if taken.is_err() {
      let question = Question::Take(before.clone());
      self.share.ask_all(&self.open, &question, TAKE).await;
    }
    taken.map(|()| Share::missing(&self.open))
  }
}

impl Drop for Changing<'_> {
  fn drop(&mut self) {
    if !self.is_taken {
      self.share.tell(&self.open, &[News::Forget]);
    }
  }
}
