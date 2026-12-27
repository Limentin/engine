//! The connections between two gateways. Each side has one of its own, on which it tells and asks.

use std::collections::HashMap;
use std::future::pending;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use limentin_base::{Level, Name, QuietLog, log};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter, split};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::wire::{Kind, LARGEST, Message, hear_hello, read, say_hello, write};
use crate::{Cluster, Host, MemberStatus, lock, since};

/// Messages that wait. Whoever can't keep up is told everything once more instead.
const WAITING: usize = 4096;
const FIRST_PAUSE: Duration = Duration::from_millis(100);
const LONGEST_PAUSE: Duration = Duration::from_secs(2);
/// Before the other side has shown who it is.
const HANDSHAKE: Duration = Duration::from_secs(3);
/// Questions of one gateway that are answered at the same time.
const QUESTIONS: usize = 64;

static REFUSED: std::sync::LazyLock<QuietLog> = std::sync::LazyLock::new(QuietLog::default);

/// The connection that this gateway has opened to another one.
pub struct Link {
  address: String,
  /// Who should be there, if the config says so.
  pub expected: Option<Name>,
  state: Mutex<State>,
  numbers: AtomicU64,
}

struct State {
  name: Option<Name>,
  is_myself: bool,
  here: Option<mpsc::Sender<Message>>,
  /// Its address, while it is here.
  place: Option<SocketAddr>,
  asked: HashMap<u64, oneshot::Sender<Bytes>>,
  since: Instant,
  round_trip: Option<Duration>,
  /// What went wrong the last time, so that it is said only once.
  trouble: String,
}

impl Link {
  pub fn new(address: String, expected: Option<Name>) -> Self {
    Self {
      address,
      state: Mutex::new(State {
        name: expected.clone(),
        is_myself: false,
        here: None,
        place: None,
        asked: HashMap::new(),
        since: Instant::now(),
        round_trip: None,
        trouble: String::new(),
      }),
      expected,
      numbers: AtomicU64::new(0),
    }
  }

  pub fn name(&self) -> Option<Name> {
    lock(&self.state).name.clone()
  }

  /// Where to send datagrams for this gateway, if the link is one to it.
  pub fn place_of(&self, who: &Name) -> Option<SocketAddr> {
    let state = lock(&self.state);
    let is_it = state.here.is_some() && state.name.as_ref() == Some(who);
    state.place.filter(|_| is_it)
  }

  pub fn is_here(&self) -> bool {
    lock(&self.state).here.is_some()
  }

  pub fn is_myself(&self) -> bool {
    lock(&self.state).is_myself
  }

  pub fn status(&self) -> MemberStatus {
    let state = lock(&self.state);
    let name = state.name.as_ref();
    MemberStatus {
      name: name.map_or_else(|| self.address.clone(), ToString::to_string),
      address: self.address.clone(),
      is_here: state.here.is_some(),
      seconds: since(state.since),
      round_trip_ms: state.round_trip.map(|time| time.as_secs_f64() * 1000.0),
    }
  }

  fn send(&self, message: Message) {
    let mut state = lock(&self.state);
    // Without its sender, the connection ends and comes back with everything.
    if state
      .here
      .as_ref()
      .is_some_and(|here| here.try_send(message).is_err())
    {
      state.here = None;
    }
  }

  pub fn tell(&self, news: Bytes) {
    self.send(Message::new(Kind::News, 0, news));
  }

  pub async fn ask(&self, question: Bytes, time: Duration) -> Option<Bytes> {
    let id = self.numbers.fetch_add(1, Ordering::Relaxed);
    let (answer, answered) = oneshot::channel();
    lock(&self.state).asked.insert(id, answer);
    self.send(Message::new(Kind::Question, id, question));
    let answered = timeout(time, answered).await;
    lock(&self.state).asked.remove(&id);
    answered.ok()?.ok()
  }

  /// Opens the connection, again and again.
  pub async fn keep(self: Arc<Self>, cluster: Weak<Cluster>) {
    let mut pause = FIRST_PAUSE;
    loop {
      let Some(strong) = cluster.upgrade() else {
        return;
      };
      let silence = strong.silence;
      let met = timeout(HANDSHAKE, self.meet(&strong)).await;
      let met = met.unwrap_or_else(|_| Err(io::Error::other("no answer in time")));
      let trouble = match met {
        Ok((name, stream)) => {
          pause = FIRST_PAUSE;
          let error = self.talk(strong, name, stream, silence).await;
          let mut state = lock(&self.state);
          state.here = None;
          state.asked.clear();
          state.since = Instant::now();
          match error.kind() {
            io::ErrorKind::UnexpectedEof => "it has left".to_owned(),
            _ => error.to_string(),
          }
        }
        Err(error) => {
          drop(strong);
          error.to_string()
        }
      };
      if self.is_myself() {
        // Among the addresses of a name in DNS, one is our own.
        return pending().await;
      }
      let is_new = {
        let mut state = lock(&self.state);
        let is_new = state.trouble != trouble;
        state.trouble.clone_from(&trouble);
        is_new
      };
      if is_new {
        let status = self.status();
        Level::Error.log(&format!(
          "cluster: {} at {} isn't here: {trouble}",
          status.name, status.address
        ));
      }
      sleep(pause).await;
      pause = (pause * 2).min(LONGEST_PAUSE);
    }
  }

  async fn meet(
    &self,
    cluster: &Cluster,
  ) -> io::Result<(Name, tokio_rustls::client::TlsStream<TcpStream>)> {
    let stream = TcpStream::connect(&self.address).await?;
    lock(&self.state).place = stream.peer_addr().ok();
    stream.set_nodelay(true)?;
    let connector = TlsConnector::from(Arc::clone(&cluster.identity.client));
    // Nobody looks at it, because the key says enough.
    let nobody = ServerName::try_from("cluster").map_err(io::Error::other)?;
    let mut stream = connector.connect(nobody, stream).await?;
    say_hello(&mut stream, &cluster.me).await?;
    let hello = hear_hello(&mut stream).await?;
    let name = Name::try_from(hello.name.as_str()).map_err(io::Error::other)?;
    if hello.run == cluster.me.run {
      lock(&self.state).is_myself = true;
      return Err(io::Error::other("it is this gateway"));
    }
    if name == cluster.name {
      let why = format!("it is called {name} too, and each gateway needs a name of its own");
      return Err(io::Error::other(why));
    }
    if self
      .expected
      .as_ref()
      .is_some_and(|expected| *expected != name)
    {
      return Err(io::Error::other(format!("{name} is there")));
    }
    cluster.relay.meet(&name, hello.run);
    Ok((name, stream))
  }

  /// Returns why it is over.
  async fn talk(
    &self,
    cluster: Arc<Cluster>,
    name: Name,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    silence: Duration,
  ) -> io::Error {
    let (from, to) = split(stream);
    let (sender, mut waiting) = mpsc::channel(WAITING);
    {
      let mut state = lock(&self.state);
      state.name = Some(name.clone());
      state.here = Some(sender);
      state.since = Instant::now();
      state.trouble.clear();
    }
    log(&format!("cluster: {name} is here"));
    // From here on, whatever changes waits behind this.
    let everything = cluster.host.upgrade().map(|host| host.everything());
    drop(cluster);
    let start = Instant::now();
    let everything = everything.unwrap_or_default();
    let over = tokio::select! {
      over = say(to, everything, &mut waiting, silence, start) => over,
      over = self.hear(from, silence, start) => over,
    };
    over.err().unwrap_or_else(|| io::Error::other("it is over"))
  }

  /// Hears the answers.
  async fn hear(
    &self,
    from: impl AsyncRead + Unpin,
    silence: Duration,
    start: Instant,
  ) -> io::Result<()> {
    let mut from = BufReader::new(from);
    loop {
      let message = timeout(silence, read(&mut from, LARGEST)).await;
      let message = message.map_err(|_| io::Error::other("it is silent"))??;
      match message.kind {
        Kind::Pong => {
          let sent = Duration::from_micros(message.id);
          lock(&self.state).round_trip = Some(start.elapsed().saturating_sub(sent));
        }
        Kind::Answer => {
          let asked = lock(&self.state).asked.remove(&message.id);
          if let Some(asked) = asked {
            let _ = asked.send(message.body);
          }
        }
        _ => {}
      }
    }
  }
}

/// Says everything, then what is new, and that we are still here.
async fn say(
  to: impl AsyncWrite + Unpin,
  everything: Vec<Bytes>,
  waiting: &mut mpsc::Receiver<Message>,
  silence: Duration,
  start: Instant,
) -> io::Result<()> {
  let mut to = BufWriter::new(to);
  for news in everything {
    let news = Message::new(Kind::News, 0, news);
    timeout(silence, write(&mut to, &news)).await??;
  }
  let mut pings = interval(silence / 3);
  pings.set_missed_tick_behavior(MissedTickBehavior::Delay);
  loop {
    let message = tokio::select! {
      biased;
      _ = pings.tick() => {
        let now = u64::try_from(start.elapsed().as_micros()).unwrap_or(0);
        Message::new(Kind::Ping, now, Bytes::new())
      }
      message = waiting.recv() => {
        message.ok_or_else(|| io::Error::other("it couldn't keep up"))?
      }
    };
    timeout(silence, write(&mut to, &message)).await??;
    timeout(silence, to.flush()).await??;
  }
}

/// Listens to another gateway on the connection that it has opened.
pub async fn serve(cluster: Arc<Cluster>, stream: TcpStream, address: SocketAddr) {
  let met = timeout(HANDSHAKE, async {
    stream.set_nodelay(true)?;
    let acceptor = TlsAcceptor::from(Arc::clone(&cluster.identity.server));
    let mut stream = acceptor.accept(stream).await?;
    let hello = hear_hello(&mut stream).await?;
    say_hello(&mut stream, &cluster.me).await?;
    let is_other = hello.run != cluster.me.run && hello.name != cluster.me.name;
    let name = Name::try_from(hello.name.as_str()).map_err(io::Error::other)?;
    Ok::<_, io::Error>((is_other.then_some(name), hello.run, stream))
  });
  let (from, stream) = match met.await {
    Ok(Ok((Some(name), run, stream))) => {
      cluster.relay.meet(&name, run);
      (name, stream)
    }
    // It has heard who we are, and leaves.
    Ok(Ok((None, ..))) => return,
    Ok(Err(error)) => return REFUSED.log(&format!("cluster: {address} is refused: {error}")),
    Err(_) => return REFUSED.log(&format!("cluster: {address} is too slow")),
  };
  let host = cluster.host.clone();
  let silence = cluster.silence;
  drop(cluster);
  let (reader, writer) = split(stream);
  let (answers, answered) = mpsc::channel(WAITING);
  tokio::select! {
    _ = say_answers(writer, answered, silence) => {}
    _ = hear_all(&from, reader, &answers, &host, silence) => {}
  }
}

async fn say_answers(
  to: impl AsyncWrite + Unpin,
  mut answers: mpsc::Receiver<Message>,
  silence: Duration,
) -> io::Result<()> {
  let mut to = BufWriter::new(to);
  while let Some(message) = answers.recv().await {
    timeout(silence, write(&mut to, &message)).await??;
    timeout(silence, to.flush()).await??;
  }
  Ok(())
}

async fn hear_all(
  from: &Name,
  reader: impl AsyncRead + Unpin,
  answers: &mpsc::Sender<Message>,
  host: &Weak<dyn Host>,
  silence: Duration,
) -> io::Result<()> {
  let places = Arc::new(Semaphore::new(QUESTIONS));
  let mut reader = BufReader::new(reader);
  loop {
    let message = timeout(silence, read(&mut reader, LARGEST)).await??;
    let host = host.upgrade().ok_or(io::ErrorKind::NotConnected)?;
    match message.kind {
      Kind::Ping => {
        let pong = Message::new(Kind::Pong, message.id, Bytes::new());
        answers.send(pong).await.map_err(io::Error::other)?;
      }
      Kind::News => host.hear(from, message.body),
      Kind::Question => {
        let place = Arc::clone(&places).acquire_owned().await;
        let answers = answers.clone();
        let answer = host.answer(from, message.body);
        tokio::spawn(async move {
          let answer = Message::new(Kind::Answer, message.id, answer.await);
          let _ = answers.send(answer).await;
          drop(place);
        });
      }
      _ => {}
    }
  }
}
