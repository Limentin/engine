use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::Duration;

use tokio::net::lookup_host;
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep_until};

use crate::Refusal;

/// Names that are looked up at the same time. Each takes a thread, and others need some too.
const LOOKUPS: usize = 128;
/// Of one name. Whoever has more doesn't need all of them.
const MOST_ADDRESSES: usize = 16;
/// How long one address has the race for itself (RFC 8305).
const HEAD_START: Duration = Duration::from_millis(250);

/// Looks up names.
pub struct Names(Semaphore);

impl Default for Names {
  fn default() -> Self {
    Self(Semaphore::new(LOOKUPS))
  }
}

impl Names {
  /// In the order to try them. The two kinds of addresses take turns, so that a broken IPv6 costs
  /// only one try.
  ///
  /// # Errors
  /// When the name has no address.
  pub async fn look_up(&self, name: &str, port: u16) -> Result<Vec<SocketAddr>, Refusal> {
    let _place = self.0.acquire().await.map_err(|_| Refusal::Name)?;
    let found = lookup_host((name, port)).await.map_err(|_| Refusal::Name)?;
    let found = take_turns(found.collect());
    if found.is_empty() {
      return Err(Refusal::Name);
    }
    Ok(found)
  }
}

fn take_turns(found: Vec<SocketAddr>) -> Vec<SocketAddr> {
  let first_kind = found.first().is_some_and(SocketAddr::is_ipv6);
  let (first, second): (Vec<_>, Vec<_>) = found
    .into_iter()
    .partition(|one| one.is_ipv6() == first_kind);
  let (mut first, mut second) = (first.into_iter(), second.into_iter());
  let mut all = Vec::new();
  while all.len() < MOST_ADDRESSES {
    let (one, other) = (first.next(), second.next());
    if one.is_none() && other.is_none() {
      break;
    }
    all.extend(one.into_iter().chain(other));
  }
  all.truncate(MOST_ADDRESSES);
  all
}

/// Connects to the first address that answers. A new one joins in when the ones before failed, or
/// take their time.
///
/// # Errors
/// The one of the last address, when all failed.
pub async fn race<T, F>(
  addresses: &[SocketAddr],
  connect: impl Fn(SocketAddr) -> F,
) -> io::Result<(T, SocketAddr)>
where
  F: Future<Output = io::Result<T>> + Send,
{
  let mut waiting = addresses.iter().copied();
  let mut running: Vec<(SocketAddr, Pin<Box<F>>)> = Vec::new();
  let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
  let mut next = pin!(sleep_until(Instant::now()));
  poll_fn(|context| {
    loop {
      let mut index = 0;
      while let Some((address, one)) = running.get_mut(index) {
        match one.as_mut().poll(context) {
          Poll::Ready(Ok(done)) => return Poll::Ready(Ok((done, *address))),
          Poll::Ready(Err(error)) => {
            last = error;
            drop(running.remove(index));
          }
          Poll::Pending => index += 1,
        }
      }
      if waiting.len() == 0 {
        if running.is_empty() {
          let kind = last.kind();
          return Poll::Ready(Err(std::mem::replace(&mut last, kind.into())));
        }
        return Poll::Pending;
      }
      if !running.is_empty() && next.as_mut().poll(context).is_pending() {
        return Poll::Pending;
      }
      if let Some(address) = waiting.next() {
        running.push((address, Box::pin(connect(address))));
        next.as_mut().reset(Instant::now() + HEAD_START);
      }
    }
  })
  .await
}

#[cfg(test)]
mod tests {
  use std::sync::Mutex;

  use tokio::time::{sleep, timeout};

  use super::*;

  fn address(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], port))
  }

  #[test]
  fn both_kinds_take_turns_and_there_are_not_too_many() {
    let four = |port| address(port);
    let six = |port| SocketAddr::from(([0x2606, 0, 0, 0, 0, 0, 0, 1], port));
    let turns = take_turns(vec![six(1), six(2), six(3), four(1)]);
    assert_eq!(turns, [six(1), four(1), six(2), six(3)]);
    assert_eq!(
      take_turns((0..99).map(four).collect()).len(),
      MOST_ADDRESSES
    );
    assert!(take_turns(Vec::new()).is_empty());
  }

  #[tokio::test]
  async fn a_name_that_leads_nowhere_is_refused() {
    let names = Names::default();
    let found = names.look_up("localhost", 80).await.expect("this computer");
    assert!(
      found
        .iter()
        .all(|one| one.ip().is_loopback() && one.port() == 80)
    );
    assert_eq!(names.look_up("", 80).await, Err(Refusal::Name));
  }

  /// Port 1 never answers, port 2 fails at once, and all others answer.
  async fn answer(address: SocketAddr) -> io::Result<u16> {
    match address.port() {
      1 => std::future::pending().await,
      2 => Err(io::ErrorKind::ConnectionRefused.into()),
      port => {
        sleep(Duration::from_millis(5)).await;
        Ok(port)
      }
    }
  }

  #[tokio::test]
  async fn the_first_that_answers_wins() {
    let tried = Mutex::new(Vec::new());
    let run = |ports: &[u16]| {
      let all: Vec<_> = ports.iter().copied().map(address).collect();
      let tried = &tried;
      async move {
        race(&all, |one| {
          tried.lock().expect("nobody panics").push(one.port());
          answer(one)
        })
        .await
        .map(|(port, _)| port)
      }
    };
    assert_eq!(run(&[3, 4]).await.expect("an answer"), 3);
    assert_eq!(*tried.lock().expect("nobody panics"), [3], "nobody else");
    let soon = timeout(HEAD_START / 2, run(&[2, 2, 5])).await;
    assert_eq!(soon.expect("without waiting").expect("an answer"), 5);
    assert_eq!(run(&[1, 6]).await.expect("an answer"), 6);
    let error = run(&[2]).await.expect_err("nobody");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    assert!(run(&[]).await.is_err());
  }
}
