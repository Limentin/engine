use std::collections::HashMap;
use std::fmt;
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::response::Parts;
use http::uri::PathAndQuery;
use http::{Method, Request, Response};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use limentin_base::{Name, Place, QuietLog};
use limentin_config::FastCgi;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::spawn_blocking;

use crate::answer::Head;
use crate::params::{About, NO_SCRIPT, find, leads_through_file, pairs};
use crate::record::{self, End, LONGEST, Record};

/// Pieces of an answer that wait for a slow client.
const WAITING: usize = 4;
/// How long a connection without a request stays open.
const KEEP_UNUSED: Duration = Duration::from_secs(55);
/// How long the real place of a folder is remembered. A new version of a site may take its place.
const LOOK_AGAIN: Duration = Duration::from_secs(1);
/// Of what a script says to people.
const LONGEST_TROUBLE: usize = 2000;

static TROUBLE: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// A connection to a server.
pub trait Wire: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Wire for T {}

pub type Connecting<'a> = Pin<Box<dyn Future<Output = io::Result<Box<dyn Wire>>> + Send + 'a>>;

/// How to get to the servers.
pub trait Connect: Send + Sync {
  fn connect(&self, place: Place) -> Connecting<'_>;
}

/// The servers of one pool.
pub struct Clients {
  pool: Name,
  settings: Arc<FastCgi>,
  connect: Box<dyn Connect>,
  unused: Unused,
  real: Mutex<Option<(Instant, String)>>,
}

type Unused = Arc<Mutex<HashMap<Place, Vec<(Box<dyn Wire>, Instant)>>>>;

/// Why there is no answer.
#[derive(Debug)]
pub enum CallError {
  /// The server didn't begin with it.
  Unsent(String),
  /// An old connection was closed before an answer. Most likely the server had given it up and never
  /// saw the request, but a script that crashed looks the same. The request may be repeated: no
  /// other ones go over old connections.
  Stale,
  /// It did, and then something broke.
  Broken(String),
  /// Nobody can answer this.
  Impossible(&'static str),
}

impl fmt::Display for CallError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Unsent(reason) | Self::Broken(reason) => f.write_str(reason),
      Self::Stale => f.write_str("the server closed an old connection"),
      Self::Impossible(reason) => f.write_str(reason),
    }
  }
}

/// The body of an answer.
pub struct Answer(mpsc::Receiver<io::Result<Bytes>>);

impl Body for Answer {
  type Data = Bytes;
  type Error = io::Error;

  fn poll_frame(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
    let next = self.get_mut().0.poll_recv(cx);
    next.map(|piece| piece.map(|piece| piece.map(Frame::data)))
  }
}

impl Clients {
  #[must_use]
  pub fn new(pool: Name, settings: Arc<FastCgi>, connect: Box<dyn Connect>) -> Self {
    Self {
      pool,
      settings,
      connect,
      unused: Arc::default(),
      real: Mutex::new(None),
    }
  }

  #[must_use]
  pub fn settings(&self) -> &Arc<FastCgi> {
    &self.settings
  }

  /// Sends a request whose body has a length in its head, or is empty.
  ///
  /// # Errors
  /// When no answer began.
  pub async fn send<B>(
    &self,
    request: Request<B>,
    path: &PathAndQuery,
    about: &About,
    place: Place,
  ) -> Result<Response<Answer>, CallError>
  where
    B: Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Send,
  {
    let (head, body) = request.into_parts();
    let script = find(&self.settings, path.path()).map_err(CallError::Impossible)?;
    let folder = self.folder().await?;
    self.check_way(&folder, &script.name).await?;
    let pairs = pairs(&script, &folder, &head, path, about);
    let mut first = BytesMut::new();
    record::begin(&mut first, self.settings.keep > 0);
    record::params(&mut first, &pairs);
    if body.is_end_stream() {
      record::input(&mut first, 0);
    }
    let unsent = |error: io::Error| CallError::Unsent(format!("can't connect: {error}"));
    // Nobody can say whether a server has seen what went over a connection that it closed. So what
    // can't be repeated gets a new one. It takes the place of an old one, because each connection
    // keeps one process of PHP busy.
    let old = self.take(place).filter(|_| head.method.is_idempotent());
    let (mut wire, mut is_new) = match old {
      Some(wire) => (wire, false),
      None => (self.connect.connect(place).await.map_err(unsent)?, true),
    };
    // An old connection may be closed at the other end just now, which shows here or at the first
    // answer. Nothing of the body is gone yet, and the server can't have a whole request.
    if let Err(error) = wire.write_all(&first).await {
      if is_new {
        return Err(CallError::Broken(error.to_string()));
      }
      wire = self.connect.connect(place).await.map_err(unsent)?;
      is_new = true;
      let sent = wire.write_all(&first).await;
      sent.map_err(|error| CallError::Broken(error.to_string()))?;
    }
    let (tell, told) = oneshot::channel();
    let talk = Talk {
      pool: self.pool.clone(),
      has_no_body: head.method == Method::HEAD,
      tell: Some(tell),
      pieces: None,
      head: Head::default(),
      trouble: Vec::new(),
    };
    let keep = Keep {
      unused: Arc::clone(&self.unused),
      place,
      most: self.settings.keep,
    };
    tokio::spawn(carry(wire, body, talk, keep));
    let lost = |_| CallError::Broken("the connection broke".to_owned());
    told.await.map_err(lost)?.map_err(|error| match error {
      CallError::Broken(reason) if !is_new && reason == CLOSED => CallError::Stale,
      other => other,
    })
  }

  /// Where the scripts are.
  /// Refuses a script below a file, as far as this computer knows the folder.
  async fn check_way(&self, folder: &str, script: &str) -> Result<(), CallError> {
    let is_deep = script.matches('/').count() > 1;
    if self.settings.any_path || self.settings.script.is_some() || !is_deep {
      return Ok(());
    }
    let (folder, script) = (folder.to_owned(), script.to_owned());
    let found = spawn_blocking(move || leads_through_file(&folder, &script)).await;
    if found.unwrap_or(false) {
      return Err(CallError::Impossible(NO_SCRIPT));
    }
    Ok(())
  }

  async fn folder(&self) -> Result<String, CallError> {
    let Some(real) = &self.settings.real else {
      return Ok(self.settings.folder.clone());
    };
    let known = lock(&self.real).clone();
    if let Some((_, folder)) = known.filter(|(since, _)| since.elapsed() < LOOK_AGAIN) {
      return Ok(folder);
    }
    let path = real.clone();
    let found = spawn_blocking(move || path.canonicalize()).await;
    let found = found.unwrap_or_else(|error| Err(io::Error::other(error)));
    let found = found.map_err(|error| {
      let folder = real.display();
      CallError::Unsent(format!("the folder {folder} of the scripts: {error}"))
    })?;
    let folder = found.to_string_lossy().into_owned();
    *lock(&self.real) = Some((Instant::now(), folder.clone()));
    Ok(folder)
  }

  fn take(&self, place: Place) -> Option<Box<dyn Wire>> {
    let mut unused = lock(&self.unused);
    let unused = unused.get_mut(&place)?;
    while let Some((mut wire, since)) = unused.pop() {
      if since.elapsed() >= KEEP_UNUSED {
        // The others are older.
        unused.clear();
      } else if is_quiet(wire.as_mut()) {
        return Some(wire);
      }
    }
    None
  }
}

/// Whether a connection without a request is still good. Then there is nothing to read: neither an
/// end nor an error, and nothing that nobody has asked for.
fn is_quiet(wire: &mut dyn Wire) -> bool {
  let mut byte = [0];
  let mut context = Context::from_waker(Waker::noop());
  let read = Pin::new(wire).poll_read(&mut context, &mut ReadBuf::new(&mut byte));
  read.is_pending()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn is_gone(error: &io::Error) -> bool {
  use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
  matches!(
    error.kind(),
    BrokenPipe | ConnectionAborted | ConnectionReset
  )
}

/// Where a connection goes after its request.
struct Keep {
  unused: Unused,
  place: Place,
  most: usize,
}

impl Keep {
  fn put(self, wire: Box<dyn Wire>) {
    let mut unused = lock(&self.unused);
    let unused = unused.entry(self.place).or_default();
    unused.retain(|(_, since)| since.elapsed() < KEEP_UNUSED);
    if unused.len() < self.most {
      unused.push((wire, Instant::now()));
    }
  }
}

const CLOSED: &str = "the server closed the connection without an answer";

/// One request on its connection. Nobody waits for it, so it ends by itself when nobody wants the
/// answer any more. Then the server sees that the connection is gone.
async fn carry<B>(wire: Box<dyn Wire>, body: B, mut talk: Talk, keep: Keep)
where
  B: Body<Data = Bytes> + Send + Unpin,
  B::Error: Send,
{
  let (mut reader, mut writer) = tokio::io::split(wire);
  let is_whole = {
    let mut hears = pin!(talk.hear(&mut reader));
    let mut sends = pin!(send_body(body, &mut writer));
    let mut is_sent = false;
    loop {
      tokio::select! {
        heard = &mut hears => break heard && is_sent,
        sent = &mut sends, if !is_sent => match sent {
          Ok(()) => is_sent = true,
          // The answer may be there already: a server need not read everything.
          Err(Sent::Server) => break hears.await && false,
          Err(Sent::Client) => break false,
        },
      }
    }
  };
  if is_whole && keep.most > 0 {
    keep.put(reader.unsplit(writer));
  }
}

enum Sent {
  /// The client broke off, so the script must not think that this was all.
  Client,
  Server,
}

async fn send_body<B>(mut body: B, wire: &mut WriteHalf<Box<dyn Wire>>) -> Result<(), Sent>
where
  B: Body<Data = Bytes> + Send + Unpin,
  B::Error: Send,
{
  if body.is_end_stream() {
    return Ok(());
  }
  let mut head = BytesMut::new();
  while let Some(frame) = body.frame().await {
    let Ok(mut piece) = frame.map_err(|_| Sent::Client)?.into_data() else {
      continue;
    };
    while !piece.is_empty() {
      let part = piece.split_to(piece.len().min(LONGEST));
      record::input(&mut head, part.len());
      wire.write_all(&head).await.map_err(|_| Sent::Server)?;
      wire.write_all(&part).await.map_err(|_| Sent::Server)?;
      head.clear();
    }
  }
  record::input(&mut head, 0);
  wire.write_all(&head).await.map_err(|_| Sent::Server)
}

/// What is known of an answer so far.
struct Talk {
  pool: Name,
  has_no_body: bool,
  /// Until the head is there.
  tell: Option<oneshot::Sender<Result<Response<Answer>, CallError>>>,
  /// From then on.
  pieces: Option<mpsc::Sender<io::Result<Bytes>>>,
  head: Head,
  trouble: Vec<u8>,
}

impl Talk {
  /// Reads until the end of the answer. Says whether the connection is good for another one.
  async fn hear(&mut self, wire: &mut ReadHalf<Box<dyn Wire>>) -> bool {
    let end = self.hear_all(wire).await;
    self.log_trouble();
    match end {
      Ok(is_good) => is_good,
      Err(reason) => {
        if let Some(tell) = self.tell.take() {
          let _ = tell.send(Err(reason));
        } else if let Some(pieces) = self.pieces.take() {
          let _ = pieces.send(Err(io::Error::other(reason.to_string()))).await;
        }
        false
      }
    }
  }

  async fn hear_all(&mut self, wire: &mut ReadHalf<Box<dyn Wire>>) -> Result<bool, CallError> {
    let broken = |reason: &str| CallError::Broken(reason.to_owned());
    let mut buffer = BytesMut::with_capacity(16 * 1024);
    let mut has_answered = false;
    loop {
      while let Some(record) = record::read(&mut buffer).map_err(broken)? {
        has_answered = true;
        match record {
          Record::Output(piece) => {
            if !self.output(piece).await? {
              return Ok(false);
            }
          }
          Record::Trouble(text) => {
            let left = LONGEST_TROUBLE.saturating_sub(self.trouble.len());
            self.trouble.extend(text.iter().take(left));
          }
          Record::End(End::Done) if self.tell.is_some() => {
            let what = if self.head.is_empty() {
              "the script said nothing"
            } else {
              "the script ended in the head of its answer"
            };
            return Err(broken(what));
          }
          Record::End(End::Done) => return Ok(buffer.is_empty()),
          Record::End(End::Refused(reason)) => {
            return Err(CallError::Unsent(format!("the server says no: {reason}")));
          }
          Record::Other => {}
        }
      }
      buffer.reserve(8 * 1024);
      let count = match &mut self.tell {
        // Somebody may stop waiting before the answer begins.
        Some(tell) => tokio::select! {
          () = tell.closed() => return Ok(false),
          count = wire.read_buf(&mut buffer) => count,
        },
        None => match &self.pieces {
          Some(pieces) => tokio::select! {
            () = pieces.closed() => return Ok(false),
            count = wire.read_buf(&mut buffer) => count,
          },
          None => wire.read_buf(&mut buffer).await,
        },
      };
      let is_silent = !has_answered && buffer.is_empty();
      match count {
        Ok(0) if is_silent => return Err(broken(CLOSED)),
        Ok(0) => return Err(broken("the server broke off")),
        Ok(_) => {}
        // The same, when the server hadn't read everything.
        Err(error) if is_silent && is_gone(&error) => return Err(broken(CLOSED)),
        Err(error) => return Err(CallError::Broken(error.to_string())),
      }
    }
  }

  /// Says whether anybody still wants it.
  async fn output(&mut self, piece: Bytes) -> Result<bool, CallError> {
    if self.tell.is_none() {
      return Ok(self.pass(piece).await);
    }
    let Some((parts, rest)) = self.head.read(&piece).map_err(CallError::Broken)? else {
      return Ok(true);
    };
    Ok(self.begin(parts, rest).await)
  }

  async fn begin(&mut self, parts: Parts, rest: Bytes) -> bool {
    let (sender, receiver) = mpsc::channel(WAITING);
    let has_no_body = self.has_no_body || matches!(parts.status.as_u16(), 204 | 304);
    // Dropped, it is the end of the body.
    self.pieces = (!has_no_body).then_some(sender);
    let Some(tell) = self.tell.take() else {
      return false;
    };
    let answer = Response::from_parts(parts, Answer(receiver));
    tell.send(Ok(answer)).is_ok() && self.pass(rest).await
  }

  async fn pass(&mut self, piece: Bytes) -> bool {
    match &self.pieces {
      Some(pieces) if !piece.is_empty() => pieces.send(Ok(piece)).await.is_ok(),
      _ => true,
    }
  }

  fn log_trouble(&mut self) {
    let trouble = std::mem::take(&mut self.trouble);
    let text = String::from_utf8_lossy(trouble.trim_ascii());
    if !text.is_empty() {
      TROUBLE.error(&format!("pool {}: a script says {text:?}", self.pool));
    }
  }
}
