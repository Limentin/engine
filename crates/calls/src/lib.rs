//! The packets of `WebRTC` calls: which of them get in, and their way to the server of their call.
//! `webrtc` decides, `stream` carries, and `proxy` announces the calls.

mod relay;
mod tell;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use bytes::Bytes;
use limentin_base::{Name, QuietLog};
use limentin_config::WebRtc;
use limentin_quic::{Moved, Ports, Stranger, Strangers};
use limentin_stream::{Datagram, Gathered, Room, Sessions, Socket};
use limentin_webrtc::{
  Call, Calls, Direction, Limits, NotLetIn, Path, Secret, Sender, StreamReport, Terms,
};
use serde::Serialize;
use tokio::sync::mpsc::{self, Receiver, unbounded_channel};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, interval, sleep, sleep_until};

pub use relay::{carry, knock};
pub use tell::tell;

/// Clients whose datagrams are read with one call.
const BATCHES: usize = 32;
/// After an error that waiting may cure.
const PAUSE: Duration = Duration::from_millis(100);
/// Batches that wait between HTTP/3 and the calls on the same port. More are dropped.
const WAITING: usize = 4096;
/// An address that its client doesn't use any more. Clients check theirs every few seconds.
const FLOW_SILENCE: Duration = Duration::from_secs(30);
/// A client that uses an address sends more often than this. After it, the same end of the client
/// at another address has moved there.
const MOVED_AFTER: Duration = Duration::from_millis(300);
const TIDY_EVERY: Duration = Duration::from_secs(1);

/// All addresses for calls, by their names.
#[derive(Default)]
pub struct Doors(RwLock<HashMap<Name, Arc<Door>>>);

impl Doors {
  pub fn get(&self, name: &Name) -> Option<Arc<Door>> {
    let doors = self.0.read().unwrap_or_else(PoisonError::into_inner);
    doors.get(name).cloned()
  }

  pub fn set(&self, doors: HashMap<Name, Arc<Door>>) {
    *self.0.write().unwrap_or_else(PoisonError::into_inner) = doors;
  }

  /// The next process got a datagram that is perhaps for one of our calls.
  pub fn came_back(&self, moved: Moved<'_>) {
    let doors = self.0.read().unwrap_or_else(PoisonError::into_inner);
    let mut doors = doors.values();
    if let Some(door) = doors.find(|door| door.local.port() == moved.port) {
      // Without room, it is lost like in a full network.
      let _ = door.others.try_send(Gathered {
        from: moved.client,
        to: moved.to,
        datagrams: Datagram::single(Bytes::copy_from_slice(moved.bytes)),
      });
    }
  }

  /// From now on, datagrams only come from the next process. Answers still go out here.
  pub fn give_away(&self) {
    let doors = self.0.read().unwrap_or_else(PoisonError::into_inner);
    for door in doors.values() {
      door.is_given_away.store(true, Ordering::Relaxed);
    }
  }

  /// The one that has a relay on this TCP address.
  pub fn with_relay(&self, address: SocketAddr) -> Option<Arc<Door>> {
    let doors = self.0.read().unwrap_or_else(PoisonError::into_inner);
    let mut doors = doors.values();
    let has_it = |door: &&Arc<Door>| {
      let relay = door.relay();
      relay.is_some_and(|relay| relay.listen.contains(&address))
    };
    doors.find(has_it).cloned()
  }

  pub fn all(&self) -> Vec<(Name, Arc<Door>)> {
    let doors = self.0.read().unwrap_or_else(PoisonError::into_inner);
    let mut all: Vec<_> = doors
      .iter()
      .map(|(name, door)| (name.clone(), Arc::clone(door)))
      .collect();
    all.sort_unstable_by(|(one, _), (other, _)| one.as_str().cmp(other.as_str()));
    all
  }
}

/// One address for calls. It stays when the config changes.
pub struct Door {
  pub calls: Calls,
  local: SocketAddr,
  settings: RwLock<Settings>,
  /// For passwords, when the config has none.
  own_secret: Secret,
  dropped: Dropped,
  pub relays: AtomicU64,
  /// Datagrams that don't come from a socket of ours.
  others: mpsc::Sender<Gathered>,
  /// The next process reads from the socket now.
  is_given_away: AtomicBool,
}

#[derive(Default)]
struct Settings {
  public: Vec<SocketAddr>,
  relay: Option<Arc<RelayOffer>>,
}

/// What clients hear about the way over TCP.
pub struct RelayOffer {
  listen: Vec<SocketAddr>,
  pub urls: Vec<String>,
  pub lifetime: Duration,
  pub terms: Terms,
}

/// Datagrams from addresses without a call.
#[derive(Default)]
struct Dropped {
  no_check: AtomicU64,
  unknown: AtomicU64,
  unsigned: AtomicU64,
  too_many: AtomicU64,
}

impl Dropped {
  fn count(&self, why: NotLetIn) {
    let number = match why {
      NotLetIn::NoCheck => &self.no_check,
      NotLetIn::Unknown => &self.unknown,
      NotLetIn::Unsigned => &self.unsigned,
      NotLetIn::TooManyPaths => &self.too_many,
    };
    number.fetch_add(1, Ordering::Relaxed);
  }

  fn numbers(&self) -> [(&'static str, u64); 4] {
    [
      ("no_check", &self.no_check),
      ("unknown", &self.unknown),
      ("unsigned", &self.unsigned),
      ("too_many_paths", &self.too_many),
    ]
    .map(|(why, number)| (why, number.load(Ordering::Relaxed)))
  }
}

fn limits(options: &WebRtc) -> Limits {
  Limits {
    calls: options.calls,
    calls_per_client: options.calls_per_client,
    paths: options.paths_per_call,
    silence: options.silence,
  }
}

impl Door {
  fn new(
    options: &WebRtc,
    local: SocketAddr,
    secret: Option<&[u8]>,
    others: mpsc::Sender<Gathered>,
  ) -> io::Result<Self> {
    let own_secret = Secret::random();
    let own_secret = own_secret.ok_or_else(|| io::Error::other("no random numbers"))?;
    let door = Self {
      calls: Calls::new(limits(options)),
      local,
      settings: RwLock::default(),
      own_secret,
      dropped: Dropped::default(),
      relays: AtomicU64::new(0),
      others,
      is_given_away: AtomicBool::new(false),
    };
    door.change(options, secret);
    Ok(door)
  }

  /// Takes over what a new config says. The secret is for the passwords of the relay.
  pub fn change(&self, options: &WebRtc, secret: Option<&[u8]>) {
    self.calls.set_limits(limits(options));
    let public = options.public.iter();
    let port = |port: &Option<u16>| port.unwrap_or(self.local.port());
    let public: Vec<_> = public
      .map(|(ip, own)| SocketAddr::new(*ip, port(own)))
      .collect();
    let relay = options.relay.as_ref().map(|relay| {
      let secret = secret.map(|secret| Secret::new(secret.trim_ascii()));
      Arc::new(RelayOffer {
        listen: relay.listen.clone(),
        urls: relay.urls.clone(),
        lifetime: relay.lifetime,
        terms: Terms {
          secret: secret.unwrap_or_else(|| self.own_secret.clone()),
          ours: public.clone(),
        },
      })
    });
    let new = Settings { public, relay };
    *self
      .settings
      .write()
      .unwrap_or_else(PoisonError::into_inner) = new;
  }

  pub fn public(&self) -> Vec<SocketAddr> {
    let settings = self.settings.read().unwrap_or_else(PoisonError::into_inner);
    settings.public.clone()
  }

  pub fn relay(&self) -> Option<Arc<RelayOffer>> {
    let settings = self.settings.read().unwrap_or_else(PoisonError::into_inner);
    settings.relay.clone()
  }

  /// The way for an address that has none yet. Without one, the datagram is dropped, and nobody
  /// hears about it.
  pub fn let_in(&self, first: &Datagram, from: SocketAddr) -> Option<Path> {
    let packet = first.iter().next().unwrap_or_default();
    let path = self.calls.let_in(packet, from);
    path.map_err(|why| self.dropped.count(why)).ok()
  }

  /// Whether these datagrams start another call than the one that their address has.
  pub fn is_for_another(&self, datagrams: &Datagram, call: u128) -> bool {
    // Nearly everything is media, which starts with another byte.
    let mut checks = datagrams
      .iter()
      .filter(|one| matches!(one.first(), Some(0..=3)));
    checks.any(|check| self.calls.is_for_another(check, call))
  }
}

/// Passes datagrams on from HTTP/3 on the same port.
#[derive(Default)]
pub struct Gate(RwLock<Option<mpsc::Sender<Gathered>>>);

impl Gate {
  pub fn as_strangers(self: &Arc<Self>) -> Strangers {
    let gate = Arc::clone(self);
    Arc::new(move |stranger: Stranger<'_>| {
      let sender = gate.0.read().unwrap_or_else(PoisonError::into_inner);
      if let Some(sender) = &*sender {
        let bytes = Bytes::copy_from_slice(stranger.bytes);
        // Without room, it is lost like in a full network.
        let _ = sender.try_send(Gathered {
          from: stranger.from,
          to: stranger.to,
          datagrams: Datagram::together(bytes, stranger.length),
        });
      }
    })
  }

  fn open(&self, sender: mpsc::Sender<Gathered>) {
    *self.0.write().unwrap_or_else(PoisonError::into_inner) = Some(sender);
  }
}

/// Where the packets of an address come from.
pub enum Source {
  Own(Socket),
  /// HTTP/3 has the port. The socket is only for answers.
  Shared(Arc<Gate>, Socket),
}

/// An open address with the task that reads from it.
pub struct Running {
  pub is_shared: bool,
  pub door: Arc<Door>,
  stop: oneshot::Sender<()>,
  task: JoinHandle<()>,
}

impl Running {
  /// `rest` says how long open calls may go on after the stop.
  ///
  /// # Errors
  /// When the system has no address or no random numbers for it.
  pub fn start(
    options: &WebRtc,
    source: Source,
    secret: Option<&[u8]>,
    rest: impl FnOnce() -> Duration + Send + 'static,
    ports: Arc<Ports>,
  ) -> io::Result<Self> {
    let (sender, others) = mpsc::channel(WAITING);
    let (is_shared, socket, own) = match source {
      Source::Own(socket) => (false, socket, Some(Room::new(BATCHES))),
      Source::Shared(gate, socket) => {
        gate.open(sender.clone());
        (true, socket, None)
      }
    };
    let door = Arc::new(Door::new(options, socket.local_addr()?, secret, sender)?);
    let (stop, stopped) = oneshot::channel();
    let entrance = Entrance {
      door: Arc::clone(&door),
      socket: Arc::new(socket),
      quiet: Arc::default(),
      ports,
    };
    let task = tokio::spawn(entrance.run(Incoming { own, others }, stopped, rest));
    Ok(Self {
      is_shared,
      door,
      stop,
      task,
    })
  }

  pub fn local(&self) -> SocketAddr {
    self.door.local
  }

  /// Takes no new calls. Those that are open have some time to end.
  pub fn stop(self) -> JoinHandle<()> {
    let _ = self.stop.send(());
    self.task
  }
}

struct Incoming {
  /// Not if HTTP/3 has the port.
  own: Option<Room>,
  others: Receiver<Gathered>,
}

struct Entrance {
  door: Arc<Door>,
  socket: Arc<Socket>,
  quiet: Arc<QuietLog>,
  ports: Arc<Ports>,
}

/// The address of a client, and the one of ours that it sends to.
type Key = (SocketAddr, Option<IpAddr>);

/// What the door knows about an open flow.
struct Known {
  call: u128,
  sender: Sender,
  last: Instant,
  /// Shared with the flow, which answers there.
  place: Arc<Mutex<Key>>,
}

impl Entrance {
  async fn run(
    self,
    mut incoming: Incoming,
    stopped: oneshot::Receiver<()>,
    rest: impl FnOnce() -> Duration,
  ) {
    let door = Arc::clone(&self.door);
    let end = async {
      let _ = stopped.await;
      let until = Instant::now() + rest();
      while !door.calls.all().is_empty() && Instant::now() < until {
        sleep(PAUSE).await;
      }
    };
    tokio::select! {
      () = self.pass_all(&mut incoming) => {}
      () = end => {}
    }
    self.door.calls.end_all();
  }

  async fn pass_all(&self, incoming: &mut Incoming) {
    let mut sessions = Sessions::default();
    let mut open: HashMap<Key, Known> = HashMap::new();
    // There are never more messages in it than sessions.
    let (over, mut ended) = unbounded_channel::<(Arc<Mutex<Key>>, u64)>();
    let mut tidy = interval(TIDY_EVERY);
    loop {
      let came = tokio::select! {
        Some((place, number)) = ended.recv() => {
          let key = key_of(&place);
          if sessions.close(&key, number) {
            open.remove(&key);
          }
          continue;
        }
        _ = tidy.tick() => {
          self.door.calls.tidy();
          continue;
        }
        came = self.receive(incoming) => came,
      };
      for Gathered {
        from,
        to,
        datagrams,
      } in came
      {
        let key = (from, to);
        if let Some(known) = open.get_mut(&key) {
          known.last = Instant::now();
          if self.door.is_for_another(&datagrams, known.call) {
            sessions.forget(&key);
            open.remove(&key);
          }
        }
        let Some(first) = sessions.pass(&key, datagrams) else {
          continue;
        };
        let Some(path) = self.door.let_in(&first, from) else {
          self.ask_older(from, to, &first);
          continue;
        };
        if let Some(old) = find_moved(&open, &path)
          && let Some(mut known) = open.remove(&old)
        {
          // For the server it is the same client as before.
          *known.place.lock().unwrap_or_else(PoisonError::into_inner) = key;
          known.last = Instant::now();
          open.insert(key, known);
          sessions.rename(&old, key);
          let _ = sessions.pass(&key, first);
          continue;
        }
        let (number, receiver) = sessions.open(key);
        let place = Arc::new(Mutex::new(key));
        let known = Known {
          call: path.call.id,
          sender: path.sender.clone(),
          last: Instant::now(),
          place: Arc::clone(&place),
        };
        open.insert(key, known);
        let _ = sessions.pass(&key, first);
        let flow = Flow {
          path,
          client: from,
          back: Back::Udp(Arc::clone(&self.socket), Arc::clone(&place)),
          receiver,
          quiet: Arc::clone(&self.quiet),
        };
        let over = over.clone();
        tokio::spawn(async move {
          flow.run().await;
          let _ = over.send((place, number));
        });
      }
    }
  }

  async fn receive(&self, incoming: &mut Incoming) -> Vec<Gathered> {
    let Incoming { own, others } = incoming;
    tokio::select! {
      Some(came) = others.recv() => vec![came],
      came = self.receive_own(own.as_mut()) => came,
    }
  }

  async fn receive_own(&self, room: Option<&mut Room>) -> Vec<Gathered> {
    let is_given_away = self.door.is_given_away.load(Ordering::Relaxed);
    let Some(room) = room.filter(|_| !is_given_away) else {
      return std::future::pending().await;
    };
    match self.socket.receive(room).await {
      Ok(()) => room.gathered().collect(),
      Err(error) => {
        // Some systems say here that a client who got an answer is gone. That is no trouble.
        if error.kind() != io::ErrorKind::ConnectionRefused {
          let address = self.door.local;
          self
            .quiet
            .error(&format!("{address} (WebRTC): could not read: {error}"));
          sleep(PAUSE).await;
        }
        Vec::new()
      }
    }
  }

  /// The process before this one may have its call, until the next check of the client shows us
  /// who it is.
  fn ask_older(&self, client: SocketAddr, to: Option<IpAddr>, datagrams: &Datagram) {
    for bytes in datagrams.iter() {
      self.ports.ask_older(Moved {
        port: self.door.local.port(),
        client,
        to,
        bytes,
      });
    }
  }
}

fn key_of(place: &Mutex<Key>) -> Key {
  *place.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The flow of the same end of the client, if the address that it had is silent.
fn find_moved(open: &HashMap<Key, Known>, path: &Path) -> Option<Key> {
  let mut flows = open.iter();
  let moved = flows.find(|(_, known)| {
    known.call == path.call.id && known.sender == path.sender && known.last.elapsed() >= MOVED_AFTER
  });
  moved.map(|(key, _)| *key)
}

/// How packets come back to a client.
pub enum Back {
  /// From the address of ours that it knows.
  Udp(Arc<Socket>, Arc<Mutex<Key>>),
  /// Over its TCP connection, as if they came from this address.
  Relay(mpsc::Sender<(SocketAddr, Datagram)>, SocketAddr),
}

/// The packets between one address of a client and the server of its call. The server sees a socket
/// of its own for each, so both ends can check their connection as if nobody was between them.
pub struct Flow {
  pub path: Path,
  pub client: SocketAddr,
  pub back: Back,
  pub receiver: Receiver<Datagram>,
  pub quiet: Arc<QuietLog>,
}

impl Flow {
  pub async fn run(mut self) {
    let call = Arc::clone(&self.path.call);
    let to = self.path.server;
    let server = call.dial(to, self.client).and_then(Socket::new);
    let server = match server {
      Ok(server) => server,
      Err(error) => {
        let text = format!("{}: no way for a call to {to}: {error}", call.server);
        return self.quiet.log(&text);
      }
    };
    let mut last = Instant::now();
    let over = call.over();
    let mut over = std::pin::pin!(over);
    loop {
      tokio::select! {
        datagram = self.receiver.recv() => {
          // Its address goes on with another call.
          let Some(datagram) = datagram else { return };
          last = Instant::now();
          call.pass(Direction::FromClient, datagram.iter(), last.into_std());
          self.tell(server.pass_on(&datagram).await);
        }
        room = server.receive_shared() => {
          let room = match room {
            Ok(room) => room,
            Err(error) => {
              self.tell(Err(error));
              continue;
            }
          };
          let now = std::time::Instant::now();
          for Gathered { datagrams, .. } in room.gathered() {
            call.pass(Direction::ToClient, datagrams.iter(), now);
            self.answer(datagrams).await;
          }
        }
        () = sleep_until(last + FLOW_SILENCE) => return,
        _ = &mut over => return,
      }
    }
  }

  async fn answer(&self, datagrams: Datagram) {
    match &self.back {
      Back::Udp(socket, place) => {
        let (client, from) = key_of(place);
        // A client that is gone doesn't have to know.
        let _ = socket.answer(&datagrams, client, from).await;
      }
      // Without room, it is lost like in a full network.
      Back::Relay(sender, from) => drop(sender.try_send((*from, datagrams))),
    }
  }

  /// Every system error here is about one packet, and calls get over that.
  fn tell(&self, result: io::Result<()>) {
    if let Err(error) = result {
      let (server, to) = (&self.path.call.server, self.path.server);
      let text = format!("{server}: a packet of a call to {to} was lost: {error}");
      self.quiet.log(&text);
    }
  }
}

/// The first half is enough to find it. The other one stays secret, because the whole number leads
/// to the call.
pub fn label(id: u128) -> String {
  format!("{:016x}", id >> 64)
}

/// One address for calls, for people and programs that look.
#[derive(Debug, Serialize)]
pub struct WebRtcStatus {
  pub name: String,
  pub address: SocketAddr,
  /// Where clients find it.
  pub public: Vec<SocketAddr>,
  /// Since the start.
  pub announced: u64,
  /// Connections of clients without UDP.
  pub relays: u64,
  /// Datagrams from addresses without a call, by reason.
  pub dropped: Vec<(&'static str, u64)>,
  pub from_client: Sum,
  pub to_client: Sum,
  pub calls: Vec<CallStatus>,
}

/// All media in one direction since the start.
#[derive(Debug, Serialize)]
pub struct Sum {
  pub bytes: u64,
  pub packets: u64,
  pub lost: u64,
  pub late: u64,
}

impl From<limentin_webrtc::Sum> for Sum {
  fn from(sum: limentin_webrtc::Sum) -> Self {
    Self {
      bytes: sum.bytes,
      packets: sum.packets,
      lost: sum.lost,
      late: sum.late,
    }
  }
}

#[derive(Debug, Serialize)]
pub struct CallStatus {
  pub id: String,
  pub server: String,
  /// The address that it used last.
  pub client: Option<SocketAddr>,
  /// Addresses that the client used so far.
  pub paths: usize,
  pub seconds: u64,
  pub client_ms: Option<f64>,
  pub server_ms: Option<f64>,
  pub from_client: Vec<StreamStatus>,
  pub to_client: Vec<StreamStatus>,
}

#[derive(Debug, Serialize)]
pub struct StreamStatus {
  /// The number that its sender gave it.
  pub stream: u32,
  pub payload_type: u8,
  pub bits_per_second: u64,
  pub packets: u64,
  pub lost: u64,
  /// Behind a later one.
  pub late: u64,
  pub jitter_ms: Option<f64>,
}

fn as_milliseconds(time: Duration) -> f64 {
  (time.as_secs_f64() * 1e6).round() / 1e3
}

impl StreamStatus {
  fn of(stream: &StreamReport) -> Self {
    Self {
      stream: stream.stream,
      payload_type: stream.kind,
      bits_per_second: stream.bits_per_second,
      packets: stream.packets,
      lost: stream.lost,
      late: stream.late,
      jitter_ms: stream.jitter.map(as_milliseconds),
    }
  }
}

impl CallStatus {
  fn of(call: &Call) -> Self {
    let report = call.report();
    let streams = |all: &[StreamReport]| all.iter().map(StreamStatus::of).collect();
    Self {
      id: label(report.id),
      client: report.client,
      paths: report.paths,
      seconds: report.time.as_secs(),
      client_ms: report.time_to_client.map(as_milliseconds),
      server_ms: report.time_to_server.map(as_milliseconds),
      from_client: streams(&report.from_client),
      to_client: streams(&report.to_client),
      server: report.server,
    }
  }
}

impl Doors {
  pub fn status(&self) -> Vec<WebRtcStatus> {
    let doors = self.all().into_iter();
    let status = |(name, door): (Name, Arc<Door>)| {
      let [from_client, to_client] = door.calls.sums().map(Sum::from);
      let mut calls: Vec<_> = door
        .calls
        .all()
        .iter()
        .map(|call| CallStatus::of(call))
        .collect();
      calls.sort_unstable_by(|one, other| one.id.cmp(&other.id));
      WebRtcStatus {
        name: name.to_string(),
        address: door.local,
        public: door.public(),
        announced: door.calls.announced(),
        relays: door.relays.load(Ordering::Relaxed),
        dropped: door.dropped.numbers().to_vec(),
        from_client,
        to_client,
        calls,
      }
    };
    doors.map(status).collect()
  }
}
