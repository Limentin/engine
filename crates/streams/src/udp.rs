//! UDP has no connections, so the house makes sessions out of it: datagrams from one address and
//! port of a client go to the same server, and what comes back goes to that client.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::StatusCode;
use limentin_base::QuietLog;
use limentin_client::write_udp_header;
use limentin_config::{Protocol, Stream, UdpListener};
use limentin_rules::select_stream;
use limentin_stream::{Datagram, Room, Sessions, Socket};
use limentin_upstream::{Pool, Taken};
use tokio::sync::mpsc::{Receiver, unbounded_channel};
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, sleep_until};

use crate::dns::{self, Client, Here, MOST_WAITING, Step};
use crate::talk::{Between, Passes, Talk, Verdict, may_try_again};
use crate::tcp::address_of;
use crate::{House, Rooms};

/// Clients whose datagrams are read with one call.
const BATCHES: usize = 32;
/// After an error that waiting may cure.
const PAUSE: Duration = Duration::from_millis(100);
/// Datagrams without an answer that another server would get, in batches.
const MOST_KEPT: usize = 8;

/// An open address with the task that reads from it.
pub struct Running {
  pub options: UdpListener,
  pub local: SocketAddr,
  stop: oneshot::Sender<()>,
  task: JoinHandle<()>,
}

impl Running {
  /// # Errors
  /// When the socket has no address.
  pub fn start(options: UdpListener, socket: Socket, house: Arc<dyn House>) -> io::Result<Self> {
    let local = socket.local_addr()?;
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(run(
      Arc::new(socket),
      options.address,
      local.port(),
      house,
      stopped,
    ));
    Ok(Self {
      options,
      local,
      stop,
      task,
    })
  }

  /// Takes nothing new. The task ends once every session has the answers that it waits for.
  #[must_use]
  pub fn stop(self) -> JoinHandle<()> {
    let _ = self.stop.send(());
    self.task
  }
}

async fn run(
  socket: Arc<Socket>,
  address: SocketAddr,
  port: u16,
  house: Arc<dyn House>,
  mut stopped: oneshot::Receiver<()>,
) {
  let mut sessions = Sessions::default();
  // There are never more messages in it than sessions.
  let (over, mut ended) = unbounded_channel();
  let mut room = Room::new(BATCHES);
  let quiet = QuietLog::default();
  loop {
    tokio::select! {
      _ = &mut stopped => break,
      Some((key, number)) = ended.recv() => drop(sessions.close(&key, number)),
      received = socket.receive(&mut room) => {
        if let Err(error) = received {
          // Some systems say here that a client who got an answer is gone. That is no trouble.
          if error.kind() != io::ErrorKind::ConnectionRefused {
            quiet.error(&format!("{address} (UDP): could not read: {error}"));
            sleep(PAUSE).await;
          }
          continue;
        }
        for came in room.gathered() {
          let key = (came.from, came.to);
          let Some(datagram) = sessions.pass(&key, came.datagrams) else {
            continue;
          };
          let Some(place) = house.udp_places().try_take() else {
            house.udp_places().refuse();
            continue;
          };
          let (number, receiver) = sessions.open(key);
          let _ = sessions.pass(&key, datagram);
          let session = Session {
            socket: Arc::clone(&socket),
            between: Between {
              listen: address,
              local: SocketAddr::new(came.to.unwrap_or(address.ip()), port),
              client: came.from,
              private_link: None,
            },
            receiver,
            is_closed: false,
            _place: place,
          };
          let (over, house) = (over.clone(), Arc::clone(&house));
          tokio::spawn(async move {
            session.run(house).await;
            let _ = over.send((key, number));
          });
        }
      }
    }
  }
  drop((sessions, over));
  while ended.recv().await.is_some() {}
}

struct Session {
  /// The one that the client knows.
  socket: Arc<Socket>,
  between: Between,
  receiver: Receiver<Datagram>,
  /// Nothing new comes, because the address was closed.
  is_closed: bool,
  _place: OwnedSemaphorePermit,
}

/// Why a server is not asked any more.
enum Lost {
  /// The session is over, and all is well.
  Over,
  Server(StatusCode, String),
}

/// What was sent and what came back.
#[derive(Default)]
struct Count {
  questions: u64,
  answers: u64,
  /// Datagrams since the last answer.
  open: Vec<Datagram>,
}

impl Count {
  fn waits_for_answers(&self, expected: Option<u32>) -> bool {
    expected.is_some_and(|expected| self.answers < self.questions * u64::from(expected))
  }

  fn keep(&mut self, datagram: &Datagram) {
    if self.open.len() < MOST_KEPT {
      self.open.push(datagram.clone());
    }
  }
}

impl Session {
  async fn run(mut self, house: Arc<dyn House>) {
    let rooms = house.rooms();
    let listen = rooms
      .config()
      .nearest(Protocol::Udp, self.between.listen, self.between.local);
    self.between.listen = listen;
    let streams = &rooms.config().streams;
    let Some(stream) = select_stream(streams, Protocol::Udp, listen, None) else {
      return;
    };
    if stream.dns {
      return self.answer_questions(house, &rooms, stream).await;
    }
    let stream = stream.clone();
    let mut talk = Talk::new(Some(house), &stream, self.between.clone());
    let Some(_inside) = talk.enter(&*rooms, &stream) else {
      return;
    };
    let (verdict, passes) = talk.decide(&*rooms, &stream);
    let pool = match verdict {
      Verdict::Refuse => return,
      Verdict::Answer(answer) => {
        // One answer for each question that already came.
        while let Ok(question) = self.receiver.try_recv() {
          talk.received += bytes_of(&question);
          let answer = Datagram::single(answer.clone());
          talk.finished = self.answer(&mut talk, &answer).await;
        }
        return;
      }
      Verdict::Pool(pool) => rooms.pools().get(&pool).cloned(),
    };
    let hash = pool.as_ref();
    let hash = hash.and_then(|pool| talk.hash_key(pool, &*rooms));
    drop(rooms);
    if let Some(pool) = pool {
      let hash = hash.as_deref();
      self
        .talk_with(&pool, hash, &stream, &mut talk, &passes)
        .await;
    }
  }

  /// Most clients send one question and go. Some send several before the first answer.
  async fn answer_questions(
    mut self,
    house: Arc<dyn House>,
    rooms: &Arc<dyn Rooms>,
    stream: &Stream,
  ) {
    let mut talk = Talk::new(Some(Arc::clone(&house)), stream, self.between.clone());
    let Some(_inside) = talk.enter(&**rooms, stream) else {
      return;
    };
    // From here on, each question speaks for itself.
    talk.house = None;
    let Some(here) = Here::find(rooms, &stream.name, stream.protocol) else {
      return;
    };
    let client = Client {
      between: self.between.clone(),
      tls: None,
      is_datagram: true,
    };
    let mut waiting = JoinSet::new();
    loop {
      let answers: Vec<Vec<u8>> = tokio::select! {
        datagram = self.receiver.recv(), if !self.is_closed && waiting.len() < MOST_WAITING => {
          let Some(datagram) = datagram else {
            self.is_closed = true;
            continue;
          };
          let mut answers = Vec::new();
          for question in datagram.iter() {
            match dns::ask(&here, &house, &client, question) {
              Step::Done(answer) => answers.extend(answer),
              Step::Wait(wait) => {
                waiting.spawn(wait);
              }
            }
          }
          answers
        }
        Some(answer) = waiting.join_next(), if !waiting.is_empty() => {
          answer.unwrap_or_default().into_iter().collect()
        }
        else => return,
      };
      for answer in answers {
        self
          .answer(&mut talk, &Datagram::single(answer.into()))
          .await;
      }
      if waiting.is_empty() {
        // What came until now still belongs to this session, and the rest to the next one.
        self.receiver.close();
      }
    }
  }

  async fn answer(&self, talk: &mut Talk, answer: &Datagram) -> bool {
    talk.sent += bytes_of(answer);
    let (client, local) = (self.between.client, self.between.local.ip());
    let from = Some(local).filter(|ip| !ip.is_unspecified());
    self.socket.answer(answer, client, from).await.is_ok()
  }

  /// Goes to the next server when one is gone or doesn't answer, with everything that has no answer
  /// yet.
  async fn talk_with(
    &mut self,
    pool: &Pool,
    hash: Option<&str>,
    stream: &Stream,
    talk: &mut Talk,
    passes: &Passes,
  ) {
    let mut start = std::time::Instant::now();
    let mut tried = Vec::new();
    let mut count = Count::default();
    loop {
      let Some(taken) = talk.take(pool, &tried, hash).await else {
        return;
      };
      let answers_before = count.answers;
      let lost = self
        .talk_with_one(pool, stream, talk, passes, &taken, &mut count)
        .await;
      if count.answers > answers_before {
        // It worked before, so this is a new trouble.
        tried.clear();
        start = std::time::Instant::now();
      }
      tried.push(taken.server().address);
      match lost {
        Lost::Over => {
          if stream.datagrams.answers.is_none() {
            // Many protocols never answer, and that is fine.
            talk.status = StatusCode::OK;
          }
          talk.finished = !count.waits_for_answers(stream.datagrams.answers);
          return;
        }
        Lost::Server(status, why) => {
          talk.server_failed(&taken, status, &why);
          if !may_try_again(pool, &tried, start) {
            return;
          }
        }
      }
    }
  }

  async fn talk_with_one(
    &mut self,
    pool: &Pool,
    stream: &Stream,
    talk: &mut Talk,
    passes: &Passes,
    taken: &Taken,
    count: &mut Count,
  ) -> Lost {
    let bad = |error: io::Error| Lost::Server(StatusCode::BAD_GATEWAY, error.to_string());
    let (client, local) = (self.between.client, self.between.local);
    let address = address_of(taken.server().address, stream, local);
    let socket = pool.dial().open_udp(address, Some(client));
    let server = match socket.and_then(Socket::new) {
      Ok(server) => server,
      Err(error) => return bad(error),
    };
    // Only the first datagram for a server says whom it is from.
    let mut header = pool
      .send_proxy_protocol()
      .map(|_| write_udp_header(client, local));
    for datagram in std::mem::take(&mut count.open) {
      count.keep(&datagram);
      if let Err(error) = pass_on(&server, &datagram, &mut header).await {
        return bad(error);
      }
    }
    let expected = stream.datagrams.answers;
    let mut has_answered = false;
    let mut last = Instant::now();
    let mut pause = last;
    // Since when an answer is missing.
    let mut asked = last;
    loop {
      let is_waiting = count.waits_for_answers(expected);
      if self.is_closed && !is_waiting {
        return Lost::Over;
      }
      let end = if is_waiting && !count.open.is_empty() {
        asked + stream.datagrams.answer_timeout
      } else {
        last + stream.idle
      };
      let receive = async {
        sleep_until(pause).await;
        server.receive_shared().await
      };
      tokio::select! {
        datagram = self.receiver.recv(), if !self.is_closed => {
          let Some(datagram) = datagram else {
            self.is_closed = true;
            continue;
          };
          last = Instant::now();
          if count.open.is_empty() {
            asked = last;
          }
          count.questions += datagram.count();
          talk.received += bytes_of(&datagram);
          count.keep(&datagram);
          if taken.is_down() {
            let why = "it is down, so its session goes on elsewhere".to_owned();
            return Lost::Server(StatusCode::BAD_GATEWAY, why);
          }
          if let Err(error) = pass_on(&server, &datagram, &mut header).await {
            return bad(error);
          }
        }
        received = receive => {
          let room = match received {
            Ok(room) => room,
            Err(error) => return bad(error),
          };
          last = Instant::now();
          asked = last;
          if !std::mem::replace(&mut has_answered, true) {
            taken.answered(StatusCode::OK);
            talk.server_time.get_or_insert_with(|| talk.started.elapsed());
            talk.status = StatusCode::OK;
          }
          count.open.clear();
          let mut sent = 0;
          for came in room.gathered() {
            let answers = came.datagrams;
            count.answers += answers.count();
            sent += answers.bytes.len();
            let from = Some(local.ip()).filter(|ip| !ip.is_unspecified());
            // A client that is gone doesn't have to know.
            let _ = self.socket.answer(&answers, client, from).await;
          }
          talk.sent += u64::try_from(sent).unwrap_or(0);
          pause = last + passes.limits.pace(sent);
          if expected.is_some() && !count.waits_for_answers(expected) {
            // What came until now still belongs to this session, and the rest to the next one.
            self.receiver.close();
          }
        }
        () = sleep_until(end) => {
          if is_waiting && !count.open.is_empty() {
            return Lost::Server(StatusCode::GATEWAY_TIMEOUT, "no answer in time".to_owned());
          }
          self.receiver.close();
          if is_waiting {
            return Lost::Over;
          }
        }
      }
    }
  }
}

fn bytes_of(datagram: &Datagram) -> u64 {
  u64::try_from(datagram.bytes.len()).unwrap_or(0)
}

async fn pass_on(
  server: &Socket,
  datagram: &Datagram,
  header: &mut Option<Vec<u8>>,
) -> io::Result<()> {
  let Some(header) = header.take() else {
    return server.pass_on(datagram).await;
  };
  let (first, rest) = datagram.with_start(&header);
  server.pass_on(&first).await?;
  match rest {
    Some(rest) => server.pass_on(&rest).await,
    None => Ok(()),
  }
}
