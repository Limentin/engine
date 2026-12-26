use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{Receiver, Sender, channel};

use crate::datagram::Datagram;

/// Batches of datagrams that wait for one session. More of them are dropped, as a full network
/// would do.
pub const WAITING: usize = 256;

/// Which datagrams belong together: the same client, to the same address of ours.
pub type Key = (SocketAddr, Option<IpAddr>);

/// The open sessions of one UDP address.
#[derive(Default)]
pub struct Sessions {
  open: HashMap<Key, (u64, Sender<Datagram>)>,
  next: u64,
}

impl Sessions {
  /// Gives datagrams to their session. They come back when there is none.
  #[must_use]
  pub fn pass(&mut self, key: &Key, datagram: Datagram) -> Option<Datagram> {
    let Some((_, session)) = self.open.get(key) else {
      return Some(datagram);
    };
    match session.try_send(datagram) {
      Ok(()) | Err(TrySendError::Full(_)) => None,
      Err(TrySendError::Closed(datagram)) => {
        self.open.remove(key);
        Some(datagram)
      }
    }
  }

  /// Opens a session. The number tells it apart from others with the same key.
  pub fn open(&mut self, key: Key) -> (u64, Receiver<Datagram>) {
    let (sender, receiver) = channel(WAITING);
    let number = self.next;
    self.next += 1;
    self.open.insert(key, (number, sender));
    (number, receiver)
  }

  /// Forgets a session that is over, unless another one took its place.
  pub fn close(&mut self, key: &Key, number: u64) -> bool {
    let is_there = self.open.get(key).is_some_and(|(open, _)| *open == number);
    if is_there {
      self.open.remove(key);
    }
    is_there
  }

  /// The session goes on under another key.
  pub fn rename(&mut self, old: &Key, new: Key) {
    if let Some(session) = self.open.remove(old) {
      self.open.insert(new, session);
    }
  }

  /// Ends the session of this key, so that the next datagram starts another one.
  pub fn forget(&mut self, key: &Key) {
    self.open.remove(key);
  }

  #[must_use]
  pub fn len(&self) -> usize {
    self.open.len()
  }

  #[must_use]
  pub fn is_empty(&self) -> bool {
    self.open.is_empty()
  }
}

#[cfg(test)]
mod tests {
  use bytes::Bytes;

  use super::*;

  fn key(client: &str) -> Key {
    (client.parse().expect("an address"), None)
  }

  fn datagram() -> Datagram {
    Datagram::single(Bytes::from_static(b"a"))
  }

  #[test]
  fn datagrams_find_their_session_until_it_ends() {
    let mut sessions = Sessions::default();
    let (a, b) = (key("127.0.0.1:1"), key("127.0.0.1:2"));
    assert!(sessions.pass(&a, datagram()).is_some(), "there is none yet");
    let (_, mut receiver) = sessions.open(a);
    assert!(sessions.pass(&a, datagram()).is_none());
    assert!(receiver.try_recv().is_ok());
    assert!(sessions.pass(&b, datagram()).is_some(), "somebody else");
    drop(receiver);
    assert!(sessions.pass(&a, datagram()).is_some(), "it is over");
    assert!(sessions.is_empty());
  }

  #[test]
  fn the_end_of_an_old_session_leaves_the_new_one_alone() {
    let mut sessions = Sessions::default();
    let a = key("127.0.0.1:1");
    let (old, receiver) = sessions.open(a);
    drop(receiver);
    let (new, _receiver) = sessions.open(a);
    sessions.close(&a, old);
    assert_eq!(sessions.len(), 1);
    sessions.close(&a, new);
    assert_eq!(sessions.len(), 0);
  }

  #[test]
  fn a_session_that_is_too_slow_loses_datagrams() {
    let mut sessions = Sessions::default();
    let a = key("127.0.0.1:1");
    let (_, mut receiver) = sessions.open(a);
    for _ in 0..WAITING + 10 {
      assert!(sessions.pass(&a, datagram()).is_none());
    }
    let mut count = 0;
    while receiver.try_recv().is_ok() {
      count += 1;
    }
    assert_eq!(count, WAITING);
  }
}
