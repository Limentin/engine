//! Several gateways that know the same calls, so that a call goes on when its packets reach
//! another one.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::{Call, Calls, End, Host, Inner, Leg, Limits, lock};
use crate::sdp::Description;

/// What gateways tell each other about calls. Their numbers are written as text.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CallNews {
  Is(Told),
  /// These have packets, so they aren't silent anywhere.
  Here(Vec<String>),
  Over(String),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Told {
  id: String,
  server: String,
  home: SocketAddr,
  owner: IpAddr,
  legs: Vec<Leg>,
  clocks: Vec<(u8, u32)>,
  /// For whoever makes a [`Host`] of it.
  about: String,
}

/// What the others don't know yet.
pub(super) struct Unsaid {
  is: HashSet<u128>,
  over: Vec<u128>,
  /// When they last heard which calls have packets.
  here: Instant,
}

fn write(id: u128) -> String {
  format!("{id:032x}")
}

fn read(id: &str) -> Option<u128> {
  u128::from_str_radix(id, 16).ok()
}

impl Inner {
  pub(super) fn say(&mut self, id: u128) {
    if let Some(unsaid) = &mut self.unsaid {
      unsaid.is.insert(id);
    }
  }

  /// Only when somebody said so. A call that is silent here can have its packets elsewhere.
  pub(super) fn say_over(&mut self, id: u128, end: End, limits: Limits) {
    if let Some(unsaid) = &mut self.unsaid {
      unsaid.is.remove(&id);
      if end == End::Closed && unsaid.over.len() < limits.calls {
        unsaid.over.push(id);
      }
    }
  }

  fn tell(&self, id: u128) -> Option<Told> {
    let known = self.calls.get(&id)?;
    let call = &known.call;
    let mut legs = Vec::new();
    for name in &known.names {
      let of_name = self.names.get(name).into_iter().flatten();
      let mine = of_name.filter(|(_, of)| *of == id);
      legs.extend(mine.map(|(leg, _)| leg.clone()));
    }
    let clocks = lock(&call.quality).clocks.clone();
    Some(Told {
      id: write(id),
      server: call.server.clone(),
      home: call.home,
      owner: call.owner,
      legs,
      clocks: clocks.into_iter().collect(),
      about: call.host.about(),
    })
  }
}

impl Calls {
  /// What the other gateways don't know yet, or everything.
  #[must_use]
  pub fn news(&self, everything: bool) -> Vec<CallNews> {
    let often = lock(&self.limits).silence / 4;
    let mut inner = lock(&self.inner);
    let mut news = Vec::new();
    if everything {
      let all = inner.calls.keys().filter_map(|id| inner.tell(*id));
      news.extend(all.map(CallNews::Is));
      return news;
    }
    let unsaid = inner.unsaid.get_or_insert_with(|| Unsaid {
      is: HashSet::new(),
      over: Vec::new(),
      here: Instant::now(),
    });
    let (is, over) = (
      std::mem::take(&mut unsaid.is),
      std::mem::take(&mut unsaid.over),
    );
    let is_time = unsaid.here.elapsed() >= often;
    if is_time {
      unsaid.here = Instant::now();
    }
    news.extend(
      is.into_iter()
        .filter_map(|id| inner.tell(id))
        .map(CallNews::Is),
    );
    news.extend(over.into_iter().map(|id| CallNews::Over(write(id))));
    if is_time {
      let with_packets = |call: &&Arc<Call>| call.paths.load(Ordering::Acquire) > 0;
      let here = inner.calls.values().map(|known| &known.call);
      let here: Vec<_> = here
        .filter(with_packets)
        .map(|call| write(call.id))
        .collect();
      if !here.is_empty() {
        news.push(CallNews::Here(here));
      }
    }
    news
  }

  /// Hears from another gateway. `host` makes one from what the other's said about the call.
  pub fn hear(&self, news: CallNews, host: impl FnOnce(&str) -> Option<Box<dyn Host>>) {
    match news {
      CallNews::Here(ids) => {
        for call in ids.iter().filter_map(|id| self.find(read(id)?)) {
          if let Some(silent) = lock(&call.silent).as_mut() {
            *silent = Instant::now();
          }
        }
      }
      CallNews::Over(id) => {
        if let Some(id) = read(&id) {
          self.end_here(id, End::Closed);
        }
      }
      CallNews::Is(told) => {
        let Some(id) = read(&told.id) else {
          return;
        };
        let call = self.find(id).or_else(|| {
          let mut inner = lock(&self.inner);
          self.check_room(&inner, told.owner).ok()?;
          let host = host(&told.about)?;
          let call = Call::new(id, told.server, told.home, told.owner, host);
          Some(inner.add(call))
        });
        let Some(call) = call else {
          return;
        };
        let said = Description {
          legs: told.legs,
          clocks: told.clocks.into_iter().collect(),
          ..Description::default()
        };
        self.describe_here(&call, &said);
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use std::io;
  use std::sync::Mutex;
  use std::thread::sleep;
  use std::time::Duration;

  use tokio::net::UdpSocket;

  use super::*;
  use crate::calls::{NotLetIn, Report};
  use crate::stun::tests::{PASSWORD, request};

  struct Nobody(Arc<Mutex<Vec<String>>>);

  impl Host for Nobody {
    fn dial(&self, _: SocketAddr, _: SocketAddr) -> io::Result<UdpSocket> {
      Err(io::ErrorKind::Unsupported.into())
    }

    fn is_over(&self, report: &Report) {
      lock(&self.0).push(format!("{:?}", report.end));
    }

    fn about(&self) -> String {
      "a test".to_owned()
    }
  }

  const LIMITS: Limits = Limits {
    calls: 10,
    calls_per_client: 10,
    paths: 2,
    silence: Duration::from_millis(200),
  };

  fn address(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
  }

  #[test]
  fn a_call_goes_on_at_another_gateway() {
    let (one, other) = (Calls::new(LIMITS), Calls::new(LIMITS));
    let over = Arc::new(Mutex::new(Vec::new()));
    let tell = |from: &Calls, to: &Calls, everything| {
      for news in from.news(everything) {
        to.hear(news, |about| {
          assert_eq!(about, "a test");
          Some(Box::new(Nobody(Arc::clone(&over))) as _)
        });
      }
    };
    assert!(one.news(false).is_empty());
    let host = Box::new(Nobody(Arc::default()));
    let call = one.announce("a".to_owned(), address(1), address(1).ip(), host);
    let call = call.expect("room");
    let said = Description {
      legs: vec![Leg {
        name: "srv1".to_owned(),
        password: PASSWORD.to_owned(),
        server: Some(address(5)),
      }],
      ..Description::default()
    };
    one.describe(&call, &said);
    let why = |calls: &Calls| calls.let_in(&request(), address(9)).err();
    assert_eq!(why(&other), Some(NotLetIn::Unknown));
    tell(&one, &other, false);
    assert!(other.news(false).is_empty(), "it isn't its own");

    // As long as it has packets here, it isn't over there.
    let path = one.let_in(&request(), address(9)).expect("a path");
    for _ in 0..8 {
      sleep(LIMITS.silence / 4);
      tell(&one, &other, false);
      one.tidy();
      other.tidy();
    }
    let moved = other.let_in(&request(), address(9)).expect("a path");
    assert_eq!((moved.server, moved.call.id), (address(5), call.id));
    drop(path);
    for _ in 0..8 {
      sleep(LIMITS.silence / 4);
      tell(&other, &one, false);
      one.tidy();
      other.tidy();
    }
    assert!(one.find(call.id).is_some());
    drop(moved);

    // Somebody who comes later hears of it too, and all hear of its end.
    let late = Calls::new(LIMITS);
    tell(&other, &late, true);
    assert!(late.find(call.id).is_some());
    assert!(
      other
        .news(false)
        .iter()
        .all(|news| !matches!(news, CallNews::Over(_)))
    );
    other.end(call.id, End::Closed);
    let news = other.news(false);
    assert_eq!(news, [CallNews::Over(write(call.id))]);
    for calls in [&one, &late] {
      news
        .iter()
        .for_each(|news| calls.hear(news.clone(), |_| None));
      assert!(calls.find(call.id).is_none());
      assert!(calls.news(false).is_empty());
    }
    // The one that never had a packet has nothing to say about it.
    assert_eq!(*lock(&over), ["Some(Closed)"]);
  }
}
