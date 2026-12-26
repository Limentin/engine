//! What lets a client come back without a whole handshake: a ticket, which only gateways can open
//! that have its key. Each gateway makes its own keys and can give them to others.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::rand;
use rustls::server::ProducesTickets;

/// How long new tickets get the same key.
const IN_USE: Duration = Duration::from_hours(6);
/// How long a key opens tickets. Whoever finds it later can read what came before that.
const OPENS: Duration = Duration::from_hours(12);
/// Own ones and those of others.
const MOST_KEYS: usize = 256;
const ID: usize = 16;

/// A key as gateways tell each other.
#[derive(Clone, Eq, PartialEq)]
pub struct TicketKey {
  pub id: [u8; ID],
  pub key: [u8; 32],
  /// In seconds since 1970.
  pub made: u64,
}

struct Kept {
  key: RandomizedNonceKey,
  told: TicketKey,
}

#[derive(Default)]
struct Ring {
  all: BTreeMap<[u8; ID], Kept>,
  mine: Option<[u8; ID]>,
  is_said: bool,
}

/// All keys that this gateway knows.
#[derive(Default)]
pub struct Keys(Mutex<Ring>);

impl Keys {
  fn ring(&self) -> MutexGuard<'_, Ring> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner)
  }

  fn close(&self, plain: &[u8], demands: &[u8; 32], now: SystemTime) -> Option<Vec<u8>> {
    let now = seconds(now);
    let mut ring = self.ring();
    let is_fresh = |kept: &&Kept| now.abs_diff(kept.told.made) < IN_USE.as_secs();
    let mine = ring
      .mine
      .filter(|id| ring.all.get(id).filter(is_fresh).is_some());
    let mine = match mine {
      Some(mine) => mine,
      None => {
        let mut new = TicketKey {
          id: [0; ID],
          key: [0; 32],
          made: now,
        };
        rand::fill(&mut new.id).ok()?;
        rand::fill(&mut new.key).ok()?;
        let id = new.id;
        ring.keep(new, now);
        ring.mine = Some(id);
        ring.is_said = false;
        id
      }
    };
    let mut closed = plain.to_vec();
    let key = &ring.all.get(&mine)?.key;
    let nonce = key.seal_in_place_append_tag(Aad::from(demands), &mut closed);
    let nonce = nonce.ok()?;
    Some([mine.as_slice(), nonce.as_ref(), &closed].concat())
  }

  fn open(&self, ticket: &[u8], demands: &[u8; 32], now: SystemTime) -> Option<Vec<u8>> {
    let (id, rest) = ticket.split_first_chunk::<ID>()?;
    let (nonce, closed) = rest.split_first_chunk::<NONCE_LEN>()?;
    let mut closed = closed.to_vec();
    let ring = self.ring();
    let kept = ring.all.get(id)?;
    if !kept.told.opens(seconds(now)) {
      return None;
    }
    let nonce = Nonce::assume_unique_for_key(*nonce);
    let opened = kept
      .key
      .open_in_place(nonce, Aad::from(demands), &mut closed);
    let length = opened.ok()?.len();
    closed.truncate(length);
    Some(closed)
  }

  /// The own key if the others don't know it yet, or all of them.
  pub fn news(&self, everything: bool) -> Vec<TicketKey> {
    let now = seconds(SystemTime::now());
    let mut ring = self.ring();
    if everything {
      let all = ring.all.values().map(|kept| kept.told.clone());
      return all.filter(|key| key.opens(now)).collect();
    }
    if ring.is_said {
      return Vec::new();
    }
    ring.is_said = true;
    let mine = ring.mine.and_then(|id| ring.all.get(&id));
    mine.map(|kept| kept.told.clone()).into_iter().collect()
  }

  /// Another gateway has this key.
  pub fn hear(&self, key: TicketKey) {
    let now = seconds(SystemTime::now());
    if key.opens(now) {
      self.ring().keep(key, now);
    }
  }
}

impl Ring {
  fn keep(&mut self, told: TicketKey, now: u64) {
    if self.all.contains_key(&told.id) {
      return;
    }
    self.all.retain(|_, kept| kept.told.opens(now));
    if self.all.len() >= MOST_KEYS {
      let oldest = self.all.values().min_by_key(|kept| kept.told.made);
      if let Some(oldest) = oldest.map(|kept| kept.told.id) {
        self.all.remove(&oldest);
      }
    }
    if let Ok(key) = RandomizedNonceKey::new(&AES_256_GCM, &told.key) {
      self.all.insert(told.id, Kept { key, told });
    }
  }
}

impl TicketKey {
  /// The clocks of gateways may differ a little.
  fn opens(&self, now: u64) -> bool {
    now.abs_diff(self.made) < OPENS.as_secs()
  }
}

fn seconds(now: SystemTime) -> u64 {
  let since = now.duration_since(UNIX_EPOCH);
  since.map_or(0, |since| since.as_secs())
}

/// The tickets of one address. They are bound to its demands on clients, because who comes back
/// isn't asked for a certificate again.
pub struct Tickets {
  pub keys: Arc<Keys>,
  pub demands: [u8; 32],
}

impl std::fmt::Debug for Tickets {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Tickets").finish_non_exhaustive()
  }
}

impl ProducesTickets for Tickets {
  fn enabled(&self) -> bool {
    true
  }

  fn lifetime(&self) -> u32 {
    u32::try_from((OPENS.saturating_sub(IN_USE)).as_secs()).unwrap_or(0)
  }

  fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
    self.keys.close(plain, &self.demands, SystemTime::now())
  }

  fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
    self.keys.open(ticket, &self.demands, SystemTime::now())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const NONE: [u8; 32] = [0; 32];

  #[test]
  fn another_gateway_opens_a_ticket_once_it_has_the_key() {
    let (one, other) = (Keys::default(), Keys::default());
    let now = SystemTime::now();
    let ticket = one.close(b"session", &NONE, now).expect("a ticket");
    assert_eq!(
      one.open(&ticket, &NONE, now).as_deref(),
      Some(&b"session"[..])
    );
    assert_eq!(other.open(&ticket, &NONE, now), None);
    let news = one.news(false);
    assert_eq!(news.len(), 1);
    assert!(one.news(false).is_empty(), "it is told once");
    news.into_iter().for_each(|key| other.hear(key));
    assert_eq!(
      other.open(&ticket, &NONE, now).as_deref(),
      Some(&b"session"[..])
    );
    assert!(other.news(false).is_empty(), "it isn't its own");
    assert_eq!(other.news(true).len(), 1);
  }

  #[test]
  fn a_ticket_is_no_good_for_other_demands_or_when_it_was_changed() {
    let keys = Keys::default();
    let now = SystemTime::now();
    let ticket = keys.close(b"session", &NONE, now).expect("a ticket");
    assert_eq!(keys.open(&ticket, &[1; 32], now), None);
    for length in 0..ticket.len() {
      let cut = ticket.get(..length).expect("a part");
      assert_eq!(keys.open(cut, &NONE, now), None);
    }
    for index in 0..ticket.len() {
      let mut changed = ticket.clone();
      *changed.get_mut(index).expect("a byte") ^= 1;
      assert_eq!(keys.open(&changed, &NONE, now), None);
    }
  }

  #[test]
  fn keys_change_and_end() {
    let keys = Keys::default();
    let now = SystemTime::now();
    let id = |ticket: &[u8]| ticket.get(..ID).map(<[u8]>::to_vec);
    let first = keys.close(b"x", &NONE, now).expect("a ticket");
    let second = keys.close(b"x", &NONE, now).expect("a ticket");
    assert_eq!(id(&first), id(&second));
    let later = now + IN_USE;
    let third = keys.close(b"x", &NONE, later).expect("a ticket");
    assert_ne!(id(&first), id(&third));
    assert!(keys.open(&first, &NONE, later).is_some());
    assert!(keys.open(&first, &NONE, now + OPENS).is_none());
    assert!(keys.open(&third, &NONE, now + OPENS).is_some());
  }

  #[test]
  fn strangers_keys_have_a_limit() {
    let keys = Keys::default();
    let made = seconds(SystemTime::now());
    for number in 0..1000_u128 {
      keys.hear(TicketKey {
        id: number.to_be_bytes(),
        key: [7; 32],
        made,
      });
    }
    assert_eq!(keys.news(true).len(), MOST_KEYS);
  }
}
