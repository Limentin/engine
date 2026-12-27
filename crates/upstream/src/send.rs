use std::collections::HashMap;
use std::error::Error;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{HeaderValue, Request, Response, Uri, header};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use limentin_base::Place;
use tokio::time::sleep;

use crate::dial::{Dial, Purpose, To, Wire};
use crate::member::lock;

const LOOK_FOR_OLD: Duration = Duration::from_secs(10);
/// Requests at the same time on one HTTP/2 connection, before another one is opened.
const MOST_STREAMS: usize = 100;
/// Open connections to try for one request, before a new one is opened.
const MOST_REUSED: usize = 3;
/// HTTP/2 connections are asked for a sign of life, also those without a request.
const PING_EVERY: Duration = Duration::from_secs(20);
const PING_TIMEOUT: Duration = Duration::from_secs(10);

/// Sends requests to the servers of one pool, and keeps connections for the next ones.
pub struct Backends<B> {
  dial: Dial,
  open: Arc<Mutex<HashMap<Place, Open<B>>>>,
}

impl<B> Clone for Backends<B> {
  fn clone(&self) -> Self {
    Self {
      dial: self.dial.clone(),
      open: Arc::clone(&self.open),
    }
  }
}

/// The connections to one server.
struct Open<B> {
  unused: Vec<(http1::SendRequest<B>, Instant)>,
  shared: Vec<Shared<B>>,
}

/// An HTTP/2 connection with the number of requests on it.
struct Shared<B> {
  sender: http2::SendRequest<B>,
  active: Arc<AtomicUsize>,
}

impl<B> Default for Open<B> {
  fn default() -> Self {
    Self {
      unused: Vec::new(),
      shared: Vec::new(),
    }
  }
}

/// A server to send a request to.
#[derive(Clone, Copy)]
pub struct Server<'a> {
  pub address: Place,
  /// As the config names it.
  pub host: &'a str,
}

enum Connection<B> {
  Http1(http1::SendRequest<B>),
  Http2 {
    sender: http2::SendRequest<B>,
    _stream: Stream,
  },
}

/// One request on a shared connection.
struct Stream(Arc<AtomicUsize>);

impl Stream {
  fn enter(active: &Arc<AtomicUsize>) -> Self {
    active.fetch_add(1, Ordering::Relaxed);
    Self(Arc::clone(active))
  }
}

impl Drop for Stream {
  fn drop(&mut self) {
    self.0.fetch_sub(1, Ordering::Relaxed);
  }
}

impl<B> Backends<B>
where
  B: Body<Data = Bytes> + Send + Unpin + 'static,
  B::Error: Into<Box<dyn Error + Send + Sync>>,
{
  #[must_use]
  pub fn new(dial: Dial) -> Self {
    let open = Arc::new(Mutex::new(HashMap::new()));
    tokio::spawn(close_old_ones(Arc::downgrade(&open), dial.keep.idle));
    Self { dial, open }
  }

  /// Whether its connections can stay for a pool that connects like this.
  #[must_use]
  pub fn fits(&self, dial: &Dial) -> bool {
    self.dial.is_like(dial)
  }

  /// # Errors
  /// When the backend can't be reached, or breaks the connection before it answers.
  pub async fn send(
    &self,
    mut request: Request<B>,
    path: &PathAndQuery,
    server: Server<'_>,
  ) -> Result<Response<Answer<B>>, SendError> {
    let mut reused = 0;
    loop {
      let known = (reused < MOST_REUSED).then(|| self.take(server.address));
      let (mut connection, is_new) = match known.flatten() {
        Some(connection) => (connection, false),
        None => (Box::pin(self.connect(server)).await?, true),
      };
      let result = match &mut connection {
        Connection::Http1(sender) => {
          shape_http1(&mut request, path)?;
          sender.try_send_request(request).await
        }
        Connection::Http2 { sender, .. } => {
          shape_http2(&mut request, path, self.dial.tls.is_some())?;
          sender.try_send_request(request).await
        }
      };
      match result {
        Ok(answer) => return Ok(self.lend(answer, connection, server.address)),
        Err(mut error) => match error.take_message() {
          // The server closed a connection that was waiting for us. Nothing was sent.
          Some(unsent) if !is_new => {
            request = unsent;
            reused += 1;
          }
          _ => return Err(SendError::Connection(error.into_error())),
        },
      }
    }
  }

  /// Opens a connection for this request alone and writes `first` before everything else. A header
  /// of the PROXY protocol is about one client, so nobody else may use the connection.
  ///
  /// # Errors
  /// When the backend can't be reached, or breaks the connection before it answers.
  pub async fn send_alone(
    &self,
    first: &[u8],
    mut request: Request<B>,
    path: &PathAndQuery,
    server: Server<'_>,
    purpose: Purpose,
  ) -> Result<Response<Answer<B>>, SendError> {
    let wire = self
      .dial
      .connect(To {
        address: server.address,
        host: server.host,
        first,
        purpose,
        client: None,
      })
      .await
      .map_err(SendError::Connect)?;
    let answer = if wire.http2 {
      shape_http2(&mut request, path, self.dial.tls.is_some())?;
      http2_on(wire).await?.send_request(request).await
    } else {
      shape_http1(&mut request, path)?;
      if purpose == Purpose::Requests {
        request
          .headers_mut()
          .insert(header::CONNECTION, HeaderValue::from_static("close"));
      }
      http1_on(wire).await?.send_request(request).await
    };
    Ok(
      answer
        .map_err(SendError::Connection)?
        .map(|body| Answer { body, lease: None }),
    )
  }

  fn take(&self, address: Place) -> Option<Connection<B>> {
    let mut open = lock(&self.open);
    let open = open.get_mut(&address)?;
    open.shared.retain(|shared| !shared.sender.is_closed());
    let count = |shared: &&Shared<B>| shared.active.load(Ordering::Relaxed);
    if let Some(shared) = open.shared.iter().min_by_key(count)
      && count(&shared) < MOST_STREAMS
    {
      let stream = Stream::enter(&shared.active);
      return Some(Connection::Http2 {
        sender: shared.sender.clone(),
        _stream: stream,
      });
    }
    // The last one used is the least likely to be closed by the server.
    while let Some((sender, since)) = open.unused.pop() {
      if sender.is_ready() && since.elapsed() < self.dial.keep.idle {
        return Some(Connection::Http1(sender));
      }
    }
    None
  }

  async fn connect(&self, server: Server<'_>) -> Result<Connection<B>, SendError> {
    let wire = self
      .dial
      .connect(To {
        address: server.address,
        host: server.host,
        first: &[],
        purpose: Purpose::Requests,
        client: None,
      })
      .await
      .map_err(SendError::Connect)?;
    if !wire.http2 {
      return Ok(Connection::Http1(http1_on(wire).await?));
    }
    let sender = http2_on(wire).await?;
    let active = Arc::new(AtomicUsize::new(0));
    let stream = Stream::enter(&active);
    let mut open = lock(&self.open);
    open.entry(server.address).or_default().shared.push(Shared {
      sender: sender.clone(),
      active,
    });
    drop(open);
    Ok(Connection::Http2 {
      sender,
      _stream: stream,
    })
  }

  /// The connection comes back once the answer is through.
  fn lend(
    &self,
    answer: Response<Incoming>,
    connection: Connection<B>,
    address: Place,
  ) -> Response<Answer<B>> {
    // All threads share these.
    let most = self.dial.keep.connections;
    let most = most.saturating_mul(limentin_workers::count());
    let lease = Lease {
      most,
      connection: Some(connection),
      address,
      open: Arc::downgrade(&self.open),
    };
    answer.map(|body| {
      let mut answer = Answer {
        body,
        lease: Some(lease),
      };
      answer.give_back_at_the_end();
      answer
    })
  }
}

async fn http1_on<B>(wire: Wire) -> Result<http1::SendRequest<B>, SendError>
where
  B: Body<Data = Bytes> + Send + 'static,
  B::Error: Into<Box<dyn Error + Send + Sync>>,
{
  let (sender, connection) = http1::handshake(TokioIo::new(wire.stream))
    .await
    .map_err(SendError::Connection)?;
  tokio::spawn(connection.with_upgrades());
  Ok(sender)
}

async fn http2_on<B>(wire: Wire) -> Result<http2::SendRequest<B>, SendError>
where
  B: Body<Data = Bytes> + Send + Unpin + 'static,
  B::Error: Into<Box<dyn Error + Send + Sync>>,
{
  let (sender, connection) = http2::Builder::new(TokioExecutor::new())
    .timer(TokioTimer::new())
    .keep_alive_interval(PING_EVERY)
    .keep_alive_timeout(PING_TIMEOUT)
    .keep_alive_while_idle(true)
    .adaptive_window(true)
    .handshake(TokioIo::new(wire.stream))
    .await
    .map_err(SendError::Connection)?;
  tokio::spawn(connection);
  Ok(sender)
}

/// HTTP/1 names the host in a header.
fn shape_http1<B>(request: &mut Request<B>, path: &PathAndQuery) -> Result<(), SendError> {
  if let Some(authority) = request.uri().authority()
    && !request.headers().contains_key(header::HOST)
  {
    let host = HeaderValue::from_str(authority.as_str())
      .map_err(|error| SendError::Request(error.into()))?;
    request.headers_mut().insert(header::HOST, host);
  }
  // It only means something together with a `Connection` header, which is ours to write.
  request.headers_mut().remove(header::TE);
  *request.uri_mut() = path.clone().into();
  Ok(())
}

/// HTTP/2 and 3 name the host in the address of the request.
///
/// # Errors
/// When the host can't be a part of an address.
pub fn shape_http2<B>(
  request: &mut Request<B>,
  path: &PathAndQuery,
  tls: bool,
) -> Result<(), SendError> {
  let authority = match request.headers_mut().remove(header::HOST) {
    Some(host) => {
      Some(Authority::try_from(host.as_bytes()).map_err(|error| SendError::Request(error.into()))?)
    }
    None => request.uri().authority().cloned(),
  };
  let mut uri = Uri::builder()
    .scheme(if tls { Scheme::HTTPS } else { Scheme::HTTP })
    .path_and_query(path.clone());
  if let Some(authority) = authority {
    uri = uri.authority(authority);
  }
  *request.uri_mut() = uri.build().map_err(SendError::Request)?;
  Ok(())
}

async fn close_old_ones<B>(open: Weak<Mutex<HashMap<Place, Open<B>>>>, idle: Duration) {
  loop {
    sleep(LOOK_FOR_OLD).await;
    let Some(open) = open.upgrade() else {
      return;
    };
    lock(&open).retain(|_, open| {
      open
        .unused
        .retain(|(sender, since)| !sender.is_closed() && since.elapsed() < idle);
      open.shared.retain(|shared| !shared.sender.is_closed());
      !(open.unused.is_empty() && open.shared.is_empty())
    });
  }
}

/// The body of an answer. Its connection is free for others when it ends.
pub struct Answer<B> {
  body: Incoming,
  lease: Option<Lease<B>>,
}

struct Lease<B> {
  /// How many unused connections its server may have.
  most: usize,
  connection: Option<Connection<B>>,
  address: Place,
  open: Weak<Mutex<HashMap<Place, Open<B>>>>,
}

impl<B> Answer<B> {
  fn give_back_at_the_end(&mut self) {
    if self.body.is_end_stream() {
      self.give_back();
    }
  }

  fn give_back(&mut self) {
    let Some(lease) = self.lease.take() else {
      return;
    };
    if let Some(Connection::Http1(sender)) = lease.connection
      && !sender.is_closed()
      && let Some(open) = lease.open.upgrade()
    {
      let mut open = lock(&open);
      let unused = &mut open.entry(lease.address).or_default().unused;
      if unused.len() < lease.most {
        unused.push((sender, Instant::now()));
      }
    }
  }
}

impl<B: Unpin> Body for Answer<B> {
  type Data = Bytes;
  type Error = hyper::Error;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
    let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
    match &frame {
      // An answer that broke takes its connection with it.
      Some(Err(_)) => self.lease = None,
      Some(Ok(_)) => self.give_back_at_the_end(),
      None => self.give_back(),
    }
    Poll::Ready(frame)
  }

  fn is_end_stream(&self) -> bool {
    self.body.is_end_stream()
  }

  fn size_hint(&self) -> SizeHint {
    self.body.size_hint()
  }
}

#[derive(Debug)]
pub enum SendError {
  Request(http::Error),
  Connect(io::Error),
  Connection(hyper::Error),
}

impl SendError {
  /// Whether it is certain that the backend did nothing with the request.
  #[must_use]
  pub fn is_before_sending(&self) -> bool {
    match self {
      Self::Request(_) | Self::Connect(_) => true,
      // HTTP/2 servers say so when they are full or about to stop.
      Self::Connection(error) => {
        in_http2(error).and_then(h2::Error::reason) == Some(h2::Reason::REFUSED_STREAM)
      }
    }
  }

  /// Whether the server seems to be ill. A client must not be able to cause that: not by breaking
  /// off its own request, and not with a request for which an HTTP/2 server ends just that stream.
  #[must_use]
  pub fn blames_server(&self) -> bool {
    match self {
      Self::Request(_) => false,
      Self::Connect(_) => true,
      Self::Connection(error) => {
        !error.is_user() && !in_http2(error).is_some_and(h2::Error::is_reset)
      }
    }
  }
}

fn in_http2(error: &hyper::Error) -> Option<&h2::Error> {
  error.source()?.downcast_ref()
}

impl std::fmt::Display for SendError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    // The first error only says that something failed, the last one says what.
    let mut error: &dyn Error = match self {
      Self::Request(error) => error,
      Self::Connect(error) => error,
      Self::Connection(error) => error,
    };
    while let Some(source) = error.source() {
      error = source;
    }
    write!(f, "{error}")
  }
}

impl Error for SendError {}
