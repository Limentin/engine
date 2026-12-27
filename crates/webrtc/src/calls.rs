//! The calls that were announced. Only their packets get in.

mod together;

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::rand;
use limentin_base::network_of;
use tokio::net::UdpSocket;
use tokio::sync::watch;

pub use self::together::CallNews;
use self::together::Unsaid;
use crate::rtp::{StreamReport, Streams};
use crate::sdp::Description;
use crate::stun::{Id, Kind, Message, Sender};
use serde::{Deserialize, Serialize};

/// Names of one call. Each new start of its connection checks brings another one.
const MOST_LEGS: usize = 16;
/// Checks that wait for their answer, in each direction.
const MOST_CHECKS: usize = 32;

/// One end of a connection: how the server names it, and the password that signs its checks.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Leg {
  pub name: String,
  pub password: String,
  /// Where the server waits for its packets.
  pub server: Option<SocketAddr>,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
  pub calls: usize,
  /// Calls that one client may have.
  pub calls_per_client: usize,
  /// Addresses that a client uses for one call.
  pub paths: usize,
  /// How long a call may be without any.
  pub silence: Duration,
}

/// Which way a packet goes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
  FromClient,
  ToClient,
}

/// Why a call is over.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum End {
  /// Somebody said so.
  Closed,
  /// No packet came for too long.
  Silent,
  /// The gateway stopped.
  Left,
}

/// Why a packet of a stranger isn't let in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NotLetIn {
  /// It isn't a connection check, which has to be the first packet of everybody.
  NoCheck,
  /// Nobody announced its call.
  Unknown,
  /// It isn't signed with the password of the call.
  Unsigned,
  TooManyPaths,
}

/// Whoever announced a call.
pub trait Host: Send + Sync {
  /// Opens a way to the server for one address of the client.
  ///
  /// # Errors
  /// When the system can't.
  fn dial(&self, server: SocketAddr, client: SocketAddr) -> io::Result<UdpSocket>;

  /// Called once.
  fn is_over(&self, report: &Report);

  /// What another gateway needs to make the same one.
  fn about(&self) -> String;
}

/// Why a call can't be announced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Full {
  Calls,
  /// This client has too many.
  Client,
}

/// Everything about a call.
#[derive(Clone, Debug)]
pub struct Report {
  pub id: u128,
  pub server: String,
  pub time: Duration,
  /// `None` while it goes on.
  pub end: Option<End>,
  pub client: Option<SocketAddr>,
  pub paths: usize,
  pub bytes_from_client: u64,
  pub bytes_to_client: u64,
  /// The way there and back between the gateway and each side.
  pub time_to_client: Option<Duration>,
  pub time_to_server: Option<Duration>,
  pub from_client: Vec<StreamReport>,
  pub to_client: Vec<StreamReport>,
}

/// All media in one direction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Sum {
  pub bytes: u64,
  pub packets: u64,
  pub lost: u64,
  pub late: u64,
}

impl Sum {
  fn of(bytes: u64, streams: &[StreamReport]) -> Self {
    let sum = |number: fn(&StreamReport) -> u64| streams.iter().map(number).sum();
    Self {
      bytes,
      packets: sum(|one| one.packets),
      lost: sum(|one| one.lost),
      late: sum(|one| one.late),
    }
  }

  fn add(&mut self, other: Self) {
    self.bytes += other.bytes;
    self.packets += other.packets;
    self.lost += other.lost;
    self.late += other.late;
  }
}

impl Report {
  /// From the client and to it.
  #[must_use]
  pub fn sums(&self) -> [Sum; 2] {
    [
      Sum::of(self.bytes_from_client, &self.from_client),
      Sum::of(self.bytes_to_client, &self.to_client),
    ]
  }
}

#[derive(Default)]
struct Quality {
  clocks: HashMap<u8, u32>,
  from_client: Streams,
  to_client: Streams,
  /// Checks on their way to the server and to the client.
  to_server: Checks,
  to_the_client: Checks,
}

/// Measures the time between checks and their answers.
#[derive(Default)]
struct Checks {
  open: Vec<(Id, Instant)>,
  usual: Option<Duration>,
}

impl Checks {
  fn sent(&mut self, id: Id, now: Instant) {
    if self.open.iter().any(|(known, _)| *known == id) {
      return;
    }
    if self.open.len() >= MOST_CHECKS {
      self.open.remove(0);
    }
    self.open.push((id, now));
  }

  fn answered(&mut self, id: Id, now: Instant) {
    let Some(place) = self.open.iter().position(|(known, _)| *known == id) else {
      return;
    };
    let (_, sent) = self.open.swap_remove(place);
    let time = now.duration_since(sent);
    self.usual = Some(self.usual.map_or(time, |usual| (usual * 7 + time) / 8));
  }
}

pub struct Call {
  pub id: u128,
  /// As the config names it.
  pub server: String,
  /// Where it takes requests about the call. Its packets may go somewhere else.
  pub home: SocketAddr,
  owner: IpAddr,
  started: Instant,
  /// Since when it has no path, or `None` while it has one.
  silent: Mutex<Option<Instant>>,
  paths: AtomicUsize,
  all_paths: AtomicUsize,
  client: Mutex<Option<SocketAddr>>,
  bytes_from_client: AtomicU64,
  bytes_to_client: AtomicU64,
  quality: Mutex<Quality>,
  over: watch::Sender<Option<End>>,
  /// Another gateway knows more about it.
  is_from_another: bool,
  host: Box<dyn Host>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Call {
  fn new(id: u128, server: String, home: SocketAddr, owner: IpAddr, host: Box<dyn Host>) -> Self {
    Self {
      id,
      server,
      home,
      owner: network_of(owner),
      started: Instant::now(),
      silent: Mutex::new(Some(Instant::now())),
      paths: AtomicUsize::new(0),
      all_paths: AtomicUsize::new(0),
      client: Mutex::new(None),
      bytes_from_client: AtomicU64::new(0),
      bytes_to_client: AtomicU64::new(0),
      quality: Mutex::default(),
      over: watch::Sender::new(None),
      is_from_another: true,
      host,
    }
  }

  /// Opens a way to its server.
  ///
  /// # Errors
  /// When the system can't.
  pub fn dial(&self, server: SocketAddr, client: SocketAddr) -> io::Result<UdpSocket> {
    self.host.dial(server, client)
  }

  /// Waits for its end.
  pub fn over(&self) -> impl Future<Output = End> + Send + use<> {
    let mut over = self.over.subscribe();
    async move {
      let end = over.wait_for(Option::is_some).await;
      end.ok().and_then(|end| *end).unwrap_or(End::Closed)
    }
  }

  /// Measures packets that pass.
  pub fn pass<'a>(
    &self,
    direction: Direction,
    packets: impl Iterator<Item = &'a [u8]>,
    now: Instant,
  ) {
    let mut bytes = 0;
    let mut quality = lock(&self.quality);
    let all = &mut *quality;
    for packet in packets {
      bytes += packet.len() as u64;
      match packet.first() {
        Some(128..=191) => {
          let streams = match direction {
            Direction::FromClient => &mut all.from_client,
            Direction::ToClient => &mut all.to_client,
          };
          streams.came(packet, &all.clocks, now);
        }
        Some(0..=3) => {
          let Some(message) = Message::read(packet) else {
            continue;
          };
          match (message.kind, direction) {
            (Kind::Request, Direction::FromClient) => all.to_server.sent(message.id, now),
            (Kind::Answer, Direction::ToClient) => all.to_server.answered(message.id, now),
            (Kind::Request, Direction::ToClient) => all.to_the_client.sent(message.id, now),
            (Kind::Answer, Direction::FromClient) => all.to_the_client.answered(message.id, now),
            (Kind::Other, _) => {}
          }
        }
        _ => {}
      }
    }
    drop(quality);
    let sum = match direction {
      Direction::FromClient => &self.bytes_from_client,
      Direction::ToClient => &self.bytes_to_client,
    };
    sum.fetch_add(bytes, Ordering::Relaxed);
  }

  #[must_use]
  pub fn report(&self) -> Report {
    let quality = lock(&self.quality);
    Report {
      id: self.id,
      server: self.server.clone(),
      time: self.started.elapsed(),
      end: *self.over.borrow(),
      client: *lock(&self.client),
      paths: self.all_paths.load(Ordering::Relaxed),
      bytes_from_client: self.bytes_from_client.load(Ordering::Relaxed),
      bytes_to_client: self.bytes_to_client.load(Ordering::Relaxed),
      time_to_client: quality.to_the_client.usual,
      time_to_server: quality.to_server.usual,
      from_client: quality.from_client.report(),
      to_client: quality.to_client.report(),
    }
  }

  fn end(&self, end: End) {
    let is_first = self.over.send_if_modified(|over| {
      let is_first = over.is_none();
      over.get_or_insert(end);
      is_first
    });
    let had_none = self.all_paths.load(Ordering::Relaxed) == 0;
    if is_first && !(self.is_from_another && had_none) {
      self.host.is_over(&self.report());
    }
  }
}

/// One address of a client in a call. Dropping it takes the address out.
pub struct Path {
  pub call: Arc<Call>,
  pub sender: Sender,
  pub server: SocketAddr,
}

impl Drop for Path {
  fn drop(&mut self) {
    if self.call.paths.fetch_sub(1, Ordering::AcqRel) == 1 {
      *lock(&self.call.silent) = Some(Instant::now());
    }
  }
}

/// All calls of one address.
pub struct Calls {
  limits: Mutex<Limits>,
  inner: Mutex<Inner>,
  announced: AtomicU64,
}

#[derive(Default)]
struct Inner {
  calls: HashMap<u128, Known>,
  /// Two servers can choose the same name, so a name can have several calls.
  names: HashMap<String, Vec<(Leg, u128)>>,
  clients: HashMap<IpAddr, usize>,
  /// Of the calls that are over.
  over: [Sum; 2],
  /// For the other gateways, if there are any.
  unsaid: Option<Unsaid>,
}

impl Inner {
  fn add(&mut self, call: Call) -> Arc<Call> {
    let call = Arc::new(call);
    let known = Known {
      call: Arc::clone(&call),
      names: HashSet::new(),
    };
    self.calls.insert(call.id, known);
    *self.clients.entry(call.owner).or_default() += 1;
    call
  }
}

struct Known {
  call: Arc<Call>,
  names: HashSet<String>,
}

impl Calls {
  #[must_use]
  pub fn new(limits: Limits) -> Self {
    Self {
      limits: Mutex::new(limits),
      inner: Mutex::default(),
      announced: AtomicU64::new(0),
    }
  }

  pub fn set_limits(&self, limits: Limits) {
    *lock(&self.limits) = limits;
  }

  /// # Errors
  /// When there are too many.
  pub fn announce(
    &self,
    server: String,
    home: SocketAddr,
    client: IpAddr,
    host: Box<dyn Host>,
  ) -> Result<Arc<Call>, Full> {
    let mut inner = lock(&self.inner);
    self.check_room(&inner, client)?;
    let mut id = [0; 16];
    // Without good random numbers, nothing else here would be safe either.
    if rand::fill(&mut id).is_err() {
      return Err(Full::Calls);
    }
    let id = u128::from_be_bytes(id);
    self.announced.fetch_add(1, Ordering::Relaxed);
    let call = Call {
      is_from_another: false,
      ..Call::new(id, server, home, client, host)
    };
    Ok(inner.add(call))
  }

  /// Whether a client can have one more call, before a server is asked for it.
  ///
  /// # Errors
  /// When there are too many.
  pub fn has_room(&self, client: IpAddr) -> Result<(), Full> {
    self.check_room(&lock(&self.inner), client)
  }

  fn check_room(&self, inner: &Inner, client: IpAddr) -> Result<(), Full> {
    let limits = *lock(&self.limits);
    if inner.calls.len() >= limits.calls {
      return Err(Full::Calls);
    }
    let of_client = inner.clients.get(&network_of(client)).copied().unwrap_or(0);
    if of_client >= limits.calls_per_client {
      return Err(Full::Client);
    }
    Ok(())
  }

  #[must_use]
  pub fn find(&self, id: u128) -> Option<Arc<Call>> {
    let inner = lock(&self.inner);
    inner.calls.get(&id).map(|known| Arc::clone(&known.call))
  }

  #[must_use]
  pub fn has_name(&self, id: u128, name: &str) -> bool {
    let inner = lock(&self.inner);
    let known = inner.calls.get(&id);
    known.is_some_and(|known| known.names.contains(name))
  }

  /// The call on a server to which a description belongs, because it was announced before.
  #[must_use]
  pub fn of_description(&self, server: &str, said: &Description) -> Option<Arc<Call>> {
    let inner = lock(&self.inner);
    let of_leg = |leg: &Leg| {
      let ids = inner.names.get(&leg.name)?;
      let mut calls = ids.iter().filter_map(|(_, id)| inner.calls.get(id));
      calls.find(|known| known.call.server == server)
    };
    let known = said.legs.iter().find_map(of_leg)?;
    Some(Arc::clone(&known.call))
  }

  /// Adds what a new description says about a call.
  pub fn describe(&self, call: &Call, said: &Description) {
    self.describe_here(call, said);
    lock(&self.inner).say(call.id);
  }

  fn describe_here(&self, call: &Call, said: &Description) {
    lock(&call.quality).clocks.extend(&said.clocks);
    let mut inner = lock(&self.inner);
    let inner = &mut *inner;
    let Some(known) = inner.calls.get_mut(&call.id) else {
      return;
    };
    for leg in &said.legs {
      let of_name = inner.names.entry(leg.name.clone()).or_default();
      if let Some((mine, _)) = of_name.iter_mut().find(|(_, id)| *id == call.id) {
        let server = leg.server.or(mine.server);
        *mine = Leg {
          server,
          ..leg.clone()
        };
      } else if known.names.len() < MOST_LEGS {
        known.names.insert(leg.name.clone());
        of_name.push((leg.clone(), call.id));
      }
      if of_name.is_empty() {
        inner.names.remove(&leg.name);
      }
    }
  }

  /// Adds where the server of a call can be reached, when it says so later. `name` is the end that
  /// it is for, or else it is for all of them. An address that is there already stays, unless the
  /// new one is `better`.
  pub fn add_address(&self, id: u128, name: Option<&str>, address: SocketAddr, better: bool) {
    let mut inner = lock(&self.inner);
    let of_call = |(of, legs): (&String, &'_ mut Vec<(Leg, u128)>)| {
      if name.is_some_and(|name| name != of) {
        return;
      }
      for (leg, _) in legs.iter_mut().filter(|(_, of)| *of == id) {
        if better || leg.server.is_none() {
          leg.server = Some(address);
        }
      }
    };
    inner.names.iter_mut().for_each(of_call);
    inner.say(id);
  }

  /// The call of a connection check, if it is signed for one.
  fn whose(&self, message: &Message<'_>) -> Result<(Leg, u128), NotLetIn> {
    let (name, _) = message.names().ok_or(NotLetIn::NoCheck)?;
    let legs = lock(&self.inner).names.get(name).cloned();
    let legs = legs.ok_or(NotLetIn::Unknown)?;
    let is_signed = |(leg, _): &(Leg, u128)| message.is_signed_with(leg.password.as_bytes());
    legs.into_iter().find(is_signed).ok_or(NotLetIn::Unsigned)
  }

  /// Whether this is a check for another call than the one that its sender had until now.
  #[must_use]
  pub fn is_for_another(&self, packet: &[u8], call: u128) -> bool {
    let message = Message::read(packet).filter(|message| message.kind == Kind::Request);
    let whose = message.and_then(|message| self.whose(&message).ok());
    whose.is_some_and(|(_, id)| id != call)
  }

  /// Decides about the first packet from an address.
  ///
  /// # Errors
  /// Says why it isn't let in. The sender must not get an answer.
  pub fn let_in(&self, packet: &[u8], from: SocketAddr) -> Result<Path, NotLetIn> {
    let message = Message::read(packet).ok_or(NotLetIn::NoCheck)?;
    if message.kind != Kind::Request {
      return Err(NotLetIn::NoCheck);
    }
    let (leg, id) = self.whose(&message)?;
    let most = lock(&self.limits).paths;
    let inner = lock(&self.inner);
    let call = inner.calls.get(&id).map(|known| Arc::clone(&known.call));
    let (call, server) = call.zip(leg.server).ok_or(NotLetIn::Unknown)?;
    // Under the lock, so that two packets can't both take the last place.
    if call.paths.load(Ordering::Acquire) >= most {
      return Err(NotLetIn::TooManyPaths);
    }
    call.paths.fetch_add(1, Ordering::AcqRel);
    drop(inner);
    call.all_paths.fetch_add(1, Ordering::Relaxed);
    *lock(&call.silent) = None;
    *lock(&call.client) = Some(from);
    Ok(Path {
      call,
      sender: message.sender(),
      server,
    })
  }

  pub fn end(&self, id: u128, end: End) {
    let limits = *lock(&self.limits);
    lock(&self.inner).say_over(id, end, limits);
    self.end_here(id, end);
  }

  fn end_here(&self, id: u128, end: End) {
    let mut inner = lock(&self.inner);
    let Some(known) = inner.calls.remove(&id) else {
      return;
    };
    if let Some(calls) = inner.clients.get_mut(&known.call.owner) {
      *calls -= 1;
      if *calls == 0 {
        inner.clients.remove(&known.call.owner);
      }
    }
    for name in &known.names {
      if let Some(legs) = inner.names.get_mut(name) {
        legs.retain(|(_, of)| *of != id);
        if legs.is_empty() {
          inner.names.remove(name);
        }
      }
    }
    let sums = known.call.report().sums();
    for (all, sum) in inner.over.iter_mut().zip(sums) {
      all.add(sum);
    }
    drop(inner);
    known.call.end(end);
  }

  /// Everything since the start, from clients and to them.
  #[must_use]
  pub fn sums(&self) -> [Sum; 2] {
    let inner = lock(&self.inner);
    let mut all = inner.over;
    for known in inner.calls.values() {
      let sums = known.call.report().sums();
      for (all, sum) in all.iter_mut().zip(sums) {
        all.add(sum);
      }
    }
    all
  }

  /// Ends calls that nobody uses any more.
  pub fn tidy(&self) {
    let silence = lock(&self.limits).silence;
    let is_silent = |call: &Call| {
      let since = *lock(&call.silent);
      since.is_some_and(|since| since.elapsed() >= silence)
    };
    let all = self.all();
    for call in all.iter().filter(|call| is_silent(call)) {
      self.end(call.id, End::Silent);
    }
  }

  pub fn end_all(&self) {
    for call in self.all() {
      self.end(call.id, End::Left);
    }
  }

  #[must_use]
  pub fn all(&self) -> Vec<Arc<Call>> {
    let inner = lock(&self.inner);
    let calls = inner.calls.values();
    calls.map(|known| Arc::clone(&known.call)).collect()
  }

  /// Since the start.
  #[must_use]
  pub fn announced(&self) -> u64 {
    self.announced.load(Ordering::Relaxed)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::stun::tests::{PASSWORD, answer, request};

  #[derive(Clone, Default)]
  struct Listener(Arc<Mutex<Vec<Report>>>);

  impl Host for Listener {
    fn dial(&self, _: SocketAddr, _: SocketAddr) -> io::Result<UdpSocket> {
      Err(io::ErrorKind::Unsupported.into())
    }

    fn is_over(&self, report: &Report) {
      lock(&self.0).push(report.clone());
    }

    fn about(&self) -> String {
      String::new()
    }
  }

  const LIMITS: Limits = Limits {
    calls: 3,
    calls_per_client: 2,
    paths: 2,
    silence: Duration::from_millis(30),
  };

  fn address(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
  }

  fn said(password: &str, port: u16) -> Description {
    let leg = Leg {
      name: "srv1".to_owned(),
      password: password.to_owned(),
      server: Some(address(port)),
    };
    Description {
      legs: vec![leg],
      ..Description::default()
    }
  }

  fn announce(calls: &Calls, host: Listener) -> Result<Arc<Call>, Full> {
    calls.announce("a".to_owned(), address(1), address(1).ip(), Box::new(host))
  }

  #[test]
  fn only_a_signed_check_of_an_announced_call_gets_in() {
    let calls = Calls::new(LIMITS);
    let why = |packet: &[u8]| calls.let_in(packet, address(9)).err();
    assert_eq!(why(&request()), Some(NotLetIn::Unknown));
    let call = announce(&calls, Listener::default()).expect("room");
    calls.describe(&call, &said("another", 1));
    assert_eq!(why(&request()), Some(NotLetIn::Unsigned));
    calls.describe(&call, &said(PASSWORD, 1));
    assert_eq!(why(&answer()), Some(NotLetIn::NoCheck));
    assert_eq!(why(&[0x80; 40]), Some(NotLetIn::NoCheck));
    let path = calls.let_in(&request(), address(9)).expect("a path");
    assert_eq!((path.server, path.call.id), (address(1), call.id));
  }

  #[test]
  fn a_network_of_ipv6_is_one_client() {
    let calls = Calls::new(LIMITS);
    let ask = |client: &str| {
      let client = client.parse().expect("an address");
      let host = Box::new(Listener::default());
      calls.announce("a".to_owned(), address(1), client, host)
    };
    let first = ask("2001:db8::1").expect("room");
    ask("2001:db8::2").expect("room");
    assert_eq!(ask("2001:db8::3").err(), Some(Full::Client));
    calls.end(first.id, End::Closed);
    ask("2001:db8::4").expect("room again");
    ask("2001:db8:0:1::1").expect("another client");
  }

  #[test]
  fn two_servers_may_choose_the_same_name() {
    let calls = Calls::new(LIMITS);
    let mut ids = Vec::new();
    for (password, port) in [("another", 1), (PASSWORD, 2)] {
      let call = announce(&calls, Listener::default()).expect("room");
      calls.describe(&call, &said(password, port));
      ids.push(call.id);
    }
    let path = calls.let_in(&request(), address(9)).expect("a path");
    assert_eq!((path.server, path.call.id), (address(2), ids[1]));
    calls.end(ids[1], End::Closed);
    let error = calls.let_in(&request(), address(9)).err();
    assert_eq!(
      error,
      Some(NotLetIn::Unsigned),
      "the other call is still there"
    );
  }

  #[test]
  fn an_address_can_go_on_with_another_call() {
    let calls = Calls::new(LIMITS);
    let old = announce(&calls, Listener::default()).expect("room");
    calls.describe(&old, &said("another", 1));
    assert!(!calls.is_for_another(&request(), old.id));
    let new = announce(&calls, Listener::default()).expect("room");
    calls.describe(&new, &said(PASSWORD, 2));
    assert!(calls.is_for_another(&request(), old.id));
    assert!(!calls.is_for_another(&request(), new.id));
    assert!(!calls.is_for_another(&answer(), old.id));
  }

  #[test]
  fn a_server_can_say_later_where_it_is() {
    let calls = Calls::new(LIMITS);
    let call = announce(&calls, Listener::default()).expect("room");
    let mut early = said(PASSWORD, 1);
    early.legs[0].server = None;
    calls.describe(&call, &early);
    let to = || calls.let_in(&request(), address(9)).map(|path| path.server);
    assert_eq!(to(), Err(NotLetIn::Unknown));
    calls.add_address(call.id, Some("other"), address(4), true);
    assert_eq!(to(), Err(NotLetIn::Unknown));
    calls.add_address(call.id, None, address(5), false);
    assert_eq!(to(), Ok(address(5)));
    calls.add_address(call.id, None, address(6), false);
    assert_eq!(to(), Ok(address(5)));
    calls.add_address(call.id, Some("srv1"), address(7), true);
    assert_eq!(to(), Ok(address(7)));
  }

  #[test]
  fn calls_and_paths_have_limits() {
    let calls = Calls::new(LIMITS);
    let mine = || announce(&calls, Listener::default());
    let call = mine().expect("room");
    let other = mine().expect("room");
    assert_eq!(mine().err(), Some(Full::Client));
    let of_another = |last: u8| {
      let host = Box::new(Listener::default());
      calls.announce(
        "a".to_owned(),
        address(1),
        IpAddr::from([127, 0, 0, last]),
        host,
      )
    };
    assert!(of_another(2).is_ok());
    assert_eq!(of_another(3).err(), Some(Full::Calls));
    calls.end(other.id, End::Closed);
    assert!(mine().is_ok(), "a place is free again");
    calls.describe(&call, &said(PASSWORD, 1));
    let first = calls.let_in(&request(), address(8)).expect("a path");
    let _second = calls.let_in(&request(), address(9)).expect("a path");
    let error = calls.let_in(&request(), address(10)).err();
    assert_eq!(error, Some(NotLetIn::TooManyPaths));
    drop(first);
    assert!(calls.let_in(&request(), address(10)).is_ok());
  }

  #[test]
  fn a_silent_call_ends_and_its_host_hears_what_it_was() {
    let calls = Calls::new(LIMITS);
    let host = Listener::default();
    let call = announce(&calls, host.clone()).expect("room");
    calls.describe(&call, &said(PASSWORD, 1));
    let path = calls.let_in(&request(), address(9)).expect("a path");
    let now = Instant::now();
    let later = now + Duration::from_millis(5);
    call.pass(Direction::FromClient, [&request()[..]].into_iter(), now);
    call.pass(Direction::ToClient, [&answer()[..]].into_iter(), later);
    std::thread::sleep(LIMITS.silence);
    calls.tidy();
    assert!(lock(&host.0).is_empty(), "it has a path");
    drop(path);
    calls.tidy();
    assert!(lock(&host.0).is_empty(), "it was just there");
    std::thread::sleep(LIMITS.silence);
    calls.tidy();
    calls.end(call.id, End::Closed);
    let reports = lock(&host.0);
    let [report] = &reports[..] else {
      panic!("one report, not {}", reports.len());
    };
    assert_eq!(report.end, Some(End::Silent));
    assert_eq!(report.time_to_server, Some(Duration::from_millis(5)));
    assert_eq!(report.client, Some(address(9)));
    assert!(report.bytes_from_client > 80 && report.bytes_to_client > 60);
    assert_eq!(calls.sums()[0].bytes, report.bytes_from_client);
    assert!(calls.let_in(&request(), address(9)).is_err());
  }
}
