//! What gateways say to each other. A newer one may say things that an older one doesn't know, so
//! that they can be upgraded one after the other: whatever can't be read is left out.

use std::net::IpAddr;

use bytes::Bytes;
use limentin_access::News as AccessNews;
use limentin_models::BudgetNews;
use limentin_proxy::{CallNews, Purge};
use limentin_rules::TableChange;
use limentin_upstream::StickyNews;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// In one message, so that a long list doesn't hold up the rest.
const TOGETHER: usize = 500;

#[derive(Clone, Deserialize, Serialize)]
pub enum News {
  /// So many requests passed a limiter.
  Passed(String, String, u32),
  /// Something happened so many times.
  Happened(String, String, u32),
  Access(AccessNews),
  /// With the name of the `[[ai]]`.
  Budget(String, BudgetNews),
  /// With the name of the pool.
  Sticky(String, StickyNews),
  TicketKey {
    id: [u8; 16],
    key: [u8; 32],
    made: u64,
  },
  Table(TableChange),
  /// With the name of the `[[webrtc]]`.
  Call(String, CallNews),
  Purge(Purged),
  /// The config that is in use.
  Config(Version),
  /// Only its number, now and then, so that nobody stays behind.
  Uses(u64),
  /// The config that all could use doesn't come.
  Forget,
  /// The shared addresses that it has now, and since when.
  Has(Vec<(IpAddr, u64)>),
  /// It leaves, but it is back at once, so nobody has to take its addresses.
  BackSoon,
  /// The sites that it speaks for, and whether each is up.
  Sites(Vec<(String, bool)>),
  /// What stands in the ids of its QUIC connections.
  ServerId(Vec<u8>),
}

/// Answers that were thrown out of a cache.
#[derive(Clone, Deserialize, Serialize)]
pub struct Purged {
  /// So that nobody does it twice.
  pub id: u64,
  pub cache: String,
  pub what: Purge,
}

/// A config as all gateways have it, before each fills in its own values.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Version {
  pub number: u64,
  /// Where it came from.
  pub from: String,
  /// In milliseconds since 1970.
  pub at: u64,
  pub text: String,
}

impl Version {
  /// Whether all have to use this one instead of `other`. With the same number, the one that has
  /// been in use for longer stays: somebody may just have started with an old file.
  #[must_use]
  pub fn wins_over(&self, other: &Self) -> bool {
    let place = |one: &Self| (one.number, u64::MAX - one.at);
    self.text != other.text && (place(self), &self.text) > (place(other), &other.text)
  }
}

#[derive(Deserialize, Serialize)]
pub enum Question {
  /// It is answered once all of it is known.
  Hear(Vec<News>),
  /// The gateway that is asked has to ask the provider about this session.
  Renew { sign_in: String, key: String },
  /// Could you use this config?
  Prepare(Version),
  /// Use this config.
  Take(Version),
  /// Write the config into your file.
  Save,
}

/// To a question of another gateway.
#[derive(Deserialize, Serialize)]
pub enum Answer {
  Done,
  News(Vec<News>),
  /// Another change is under way.
  Busy,
  No(String),
}

pub fn write(what: &impl Serialize) -> Bytes {
  // Only maps with strange keys can't be written, and there are none.
  serde_json::to_vec(what).unwrap_or_default().into()
}

pub fn read<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
  serde_json::from_slice(bytes).ok()
}

pub fn write_news(news: &[News]) -> Vec<Bytes> {
  news.chunks(TOGETHER).map(|some| write(&some)).collect()
}

pub fn read_news(bytes: &[u8]) -> Vec<News> {
  read(bytes).unwrap_or_else(|| {
    let all: Vec<Value> = read(bytes).unwrap_or_default();
    let known = all.into_iter();
    known
      .filter_map(|one| serde_json::from_value(one).ok())
      .collect()
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn what_is_unknown_is_left_out() {
    let text = br#"[{"Uses":7},{"Weather":"rain"},{"Happened":["logins","ann",2]}]"#;
    let news = read_news(text);
    assert!(matches!(
      news.as_slice(),
      [News::Uses(7), News::Happened(.., 2)]
    ));
    for length in 0..text.len() {
      let cut = text.get(..length).expect("a part");
      assert!(read_news(cut).is_empty());
    }
  }

  #[test]
  fn all_gateways_choose_the_same_config() {
    let version = |number, at, text: &str| Version {
      number,
      at,
      text: text.to_owned(),
      from: String::new(),
    };
    let old = version(1, 100, "old file");
    let running = version(1, 50, "running");
    let changed = version(2, 200, "changed");
    assert!(running.wins_over(&old));
    assert!(!old.wins_over(&running));
    assert!(changed.wins_over(&running));
    assert!(!running.wins_over(&changed));
    assert!(
      !changed.wins_over(&version(1, 0, "changed")),
      "it is the same"
    );
    let (one, other) = (version(3, 7, "a"), version(3, 7, "b"));
    assert_ne!(one.wins_over(&other), other.wins_over(&one));
  }
}
