use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use http::{Request, Response, header};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use limentin_base::{QuietLog, log};
use limentin_client::{is_trusted, read_header};
use limentin_config::{Limits, Listener, Protocol};
use limentin_http::{Body, hold};
use limentin_tls::{Identity, is_post_quantum};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_io_timeout::TimeoutStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{ProtocolVersion, ServerConfig};
use tokio_rustls::server::TlsStream;

use crate::forward::{Ends, Guard, TlsFacts, answer, certificate_header};
use crate::gateway::Gateway;
use crate::reply::plain_answer;
use crate::tcp;

/// The largest head of a request, in bytes.
const LARGEST_HEAD: usize = 64 * 1024;
const LARGEST_HEAD_HTTP2: u32 = 64 * 1024;
/// For each HTTP/2 connection.
const MOST_STREAMS: u32 = 128;
const MOST_CANCELLED: usize = 20;
const MOST_ERRORS: usize = 100;
/// What a client may send before the backend has taken it, in bytes.
const STREAM_WINDOW: u32 = 256 * 1024;
const CONNECTION_WINDOW: u32 = 1024 * 1024;
/// What we keep of an answer that the client doesn't take yet, for each request.
const SEND_BUFFER: usize = 128 * 1024;
/// Finds clients that are gone without a goodbye.
const PING_EVERY: Duration = Duration::from_secs(20);
const PING_TIMEOUT: Duration = Duration::from_secs(20);
/// After an error that waiting may cure, such as too many open files.
const PAUSE: Duration = Duration::from_millis(100);
/// To look for connections that the system accepted before we closed the address.
const LAST_LOOK: Duration = Duration::from_millis(10);

/// Room for client connections. More of them wait.
pub struct Places {
  semaphore: Arc<Semaphore>,
  size: Mutex<usize>,
  refused: AtomicU64,
}

impl Places {
  pub fn new(size: usize) -> Self {
    let size = size.min(Semaphore::MAX_PERMITS);
    Self {
      semaphore: Arc::new(Semaphore::new(size)),
      size: Mutex::new(size),
      refused: AtomicU64::new(0),
    }
  }

  /// Counts somebody who found no place.
  pub fn refuse(&self) {
    self.refused.fetch_add(1, Ordering::Relaxed);
  }

  pub fn refused(&self) -> u64 {
    self.refused.load(Ordering::Relaxed)
  }

  /// Fewer places only count once enough connections have ended. None is cut.
  pub fn resize(&self, size: usize) {
    let new = size.min(Semaphore::MAX_PERMITS);
    let mut size = self.size.lock().unwrap_or_else(PoisonError::into_inner);
    let old = std::mem::replace(&mut *size, new);
    drop(size);
    if new >= old {
      self.semaphore.add_permits(new - old);
    } else if let Ok(gone) = u32::try_from(old - new) {
      let semaphore = Arc::clone(&self.semaphore);
      tokio::spawn(async move {
        if let Ok(gone) = semaphore.acquire_many_owned(gone).await {
          gone.forget();
        }
      });
    }
  }

  async fn take(&self) -> Option<OwnedSemaphorePermit> {
    Arc::clone(&self.semaphore).acquire_owned().await.ok()
  }

  pub fn try_take(&self) -> Option<OwnedSemaphorePermit> {
    Arc::clone(&self.semaphore).try_acquire_owned().ok()
  }
}

/// An open address with the task that accepts its connections.
pub struct Running {
  pub options: Listener,
  pub local: SocketAddr,
  stop: oneshot::Sender<()>,
  task: JoinHandle<()>,
}

impl Running {
  pub fn start(
    options: Listener,
    listener: TcpListener,
    gateway: Arc<Gateway>,
  ) -> io::Result<Self> {
    let local = listener.local_addr()?;
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(run(listener, options.address, gateway, stopped));
    Ok(Self {
      options,
      local,
      stop,
      task,
    })
  }

  /// Closes the address, and lets every open request finish. The task ends after the last one.
  pub fn stop(self) -> JoinHandle<()> {
    let _ = self.stop.send(());
    self.task
  }
}

async fn run(
  listener: TcpListener,
  address: SocketAddr,
  gateway: Arc<Gateway>,
  mut stopped: oneshot::Receiver<()>,
) {
  let (stop, stopping) = watch::channel(false);
  let door = Door {
    address,
    gateway,
    stopping,
    quiet: Arc::default(),
  };
  loop {
    // The place comes first: a connection we can't serve yet waits in the system's queue.
    let accept = async {
      let place = door.gateway.places.take().await;
      (listener.accept().await, place)
    };
    let (accepted, place) = tokio::select! {
      _ = &mut stopped => break,
      accepted = accept => accepted,
    };
    match accepted {
      Ok((stream, peer)) => door.let_in(stream, peer, place),
      Err(error) => {
        log(&format!(
          "{address}: could not accept a connection: {error}"
        ));
        sleep(PAUSE).await;
      }
    }
  }
  // The system already told these clients that they are connected.
  while let Ok(Ok((stream, peer))) = timeout(LAST_LOOK, listener.accept()).await {
    let Some(place) = door.gateway.places.try_take() else {
      break;
    };
    door.let_in(stream, peer, Some(place));
  }
  drop(listener);
  drop(door);
  let _ = stop.send(true);
  // Every connection holds a receiver until its last request is done.
  stop.closed().await;
}

/// What the connections of one address have in common.
struct Door {
  address: SocketAddr,
  gateway: Arc<Gateway>,
  stopping: watch::Receiver<bool>,
  quiet: Arc<QuietLog>,
}

/// What a connection takes up. WebSockets keep it after the HTTP part is over.
pub struct Held {
  stopping: watch::Receiver<bool>,
  _place: Option<OwnedSemaphorePermit>,
}

impl Held {
  pub fn new(stopping: watch::Receiver<bool>, place: OwnedSemaphorePermit) -> Self {
    Self {
      stopping,
      _place: Some(place),
    }
  }

  /// For a connection that doesn't exist.
  pub fn nothing() -> Self {
    let (_, stopping) = watch::channel(false);
    Self {
      stopping,
      _place: None,
    }
  }
}

impl Ends {
  /// Waits until the connection has to end, because its address closes or lets in other clients.
  pub fn have_to_leave(&self) -> impl Future<Output = ()> + Send + use<> {
    let mut stopping = self.held.stopping.clone();
    let outdated = self.is_outdated();
    async move {
      tokio::select! {
        _ = stopping.wait_for(|stop| *stop) => {}
        () = outdated => {}
      }
    }
  }

  /// Waits until the address lets in other clients than before.
  pub fn is_outdated(&self) -> impl Future<Output = ()> + Send + use<> {
    let mut outdated = self.outdated.clone();
    async move {
      match &mut outdated {
        Some(outdated) => drop(outdated.wait_for(|outdated| *outdated).await),
        None => std::future::pending().await,
      }
    }
  }
}

impl Door {
  fn let_in(&self, stream: TcpStream, peer: SocketAddr, place: Option<OwnedSemaphorePermit>) {
    let held = Arc::new(Held {
      stopping: self.stopping.clone(),
      _place: place,
    });
    let (address, gateway) = (self.address, Arc::clone(&self.gateway));
    let quiet = Arc::clone(&self.quiet);
    tokio::spawn(async move {
      if let Err(error) = serve(stream, address, peer, gateway, held).await {
        quiet.log(&format!("{address}: refused {peer}: {error}"));
      }
    });
  }
}

async fn serve(
  mut stream: TcpStream,
  address: SocketAddr,
  peer: SocketAddr,
  gateway: Arc<Gateway>,
  held: Arc<Held>,
) -> Result<(), String> {
  let _ = stream.set_nodelay(true);
  let snapshot = gateway.snapshot();
  let limits = snapshot.config.limits.clone();
  let local = stream.local_addr().unwrap_or(address);
  let address = snapshot.nearest(Protocol::Tcp, address, local);
  let mut ends = Ends {
    listen: address,
    local,
    client: peer,
    private_link: None,
    tls: None,
    alt_svc: gateway.alt_svc(address),
    outdated: snapshot.outdated(address),
    held,
  };
  let options = snapshot
    .config
    .listeners
    .iter()
    .find(|listener| listener.address == address);
  let http2 = options.is_some_and(|options| options.http2);
  if options.is_some_and(|options| options.proxy_protocol) {
    if !is_trusted(&snapshot.config.trusted_proxies, peer.ip()) {
      return Err("it is not a trusted proxy".to_owned());
    }
    match timeout(limits.header_timeout, read_header(&mut stream)).await {
      Ok(Ok(Some(named))) => {
        ends.client = named.client;
        ends.private_link = named.private_link;
      }
      Ok(Ok(None)) => {}
      Ok(Err(error)) => return Err(error.to_string()),
      Err(_) => return Err("no PROXY protocol header in time".to_owned()),
    }
  }
  let tls = snapshot.tls.get(address).cloned();
  if snapshot.streams(Protocol::Tcp, address).next().is_some() {
    let let_in = tcp::let_in(stream, &mut ends, snapshot, &gateway);
    let door = Box::pin(let_in).await?;
    return match (door, tls) {
      (tcp::Door::Http(stream), Some(tls)) => {
        speak_https(stream, &tls, &limits, gateway, ends).await
      }
      _ => Ok(()),
    };
  }
  let relay = snapshot.doors.with_relay(address);
  // The connection may live long. It must not keep an old config alive.
  drop(snapshot);

  let Some(tls) = tls else {
    if let Some(door) = relay {
      let stream = with_write_limit(stream, limits.idle_timeout);
      return speak_http_or_relay(stream, http2, &limits, gateway, ends, door).await;
    }
    // Without TLS, only the first bytes of a client say which version it speaks.
    let http2 = http2
      && timeout(limits.header_timeout, starts_http2(&stream))
        .await
        .map_err(|_| "it says nothing".to_owned())?;
    let stream = with_write_limit(stream, limits.idle_timeout);
    speak_http(stream, http2, &limits, gateway, ends).await;
    return Ok(());
  };
  speak_https(stream, &tls, &limits, gateway, ends).await
}

async fn speak_https<S>(
  stream: S,
  tls: &limentin_tls::Listener,
  limits: &Limits,
  gateway: Arc<Gateway>,
  mut ends: Ends,
) -> Result<(), String>
where
  S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let stream = with_write_limit(stream, limits.idle_timeout);
  let (stream, facts) = end_tls(stream, Arc::clone(&tls.config), tls, limits).await?;
  let http2 = facts.alpn.as_deref() == Some("h2");
  let speaks_http = facts.alpn.is_some();
  ends.tls = Some(facts);
  let relay = gateway.snapshot().doors.with_relay(ends.listen);
  if let Some(door) = relay.filter(|_| !speaks_http) {
    return speak_http_or_relay(stream, false, limits, gateway, ends, door).await;
  }
  speak_http(stream, http2, limits, gateway, ends).await;
  Ok(())
}

/// On an address that also takes the calls of clients without UDP.
async fn speak_http_or_relay<S>(
  stream: S,
  http2: bool,
  limits: &Limits,
  gateway: Arc<Gateway>,
  ends: Ends,
  door: Arc<limentin_calls::Door>,
) -> Result<(), String>
where
  S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let (is_relay, first, stream) = limentin_calls::knock(stream, limits.header_timeout).await?;
  if !is_relay {
    // No request starts like HTTP/2 does.
    let http2 = http2 && first == *b"PRI";
    speak_http(stream, http2, limits, gateway, ends).await;
    return Ok(());
  }
  let have_to_leave = ends.have_to_leave();
  let grace = limits.shutdown_timeout / 3;
  let leave = async {
    have_to_leave.await;
    sleep(grace).await;
  };
  let carry = limentin_calls::carry(stream, ends.client, door, limits.header_timeout, leave);
  // A client that is gone is no trouble.
  let _ = Box::pin(carry).await;
  Ok(())
}

/// The handshake with a client, and what it says about it.
pub async fn end_tls<S>(
  stream: S,
  config: Arc<ServerConfig>,
  tls: &limentin_tls::Listener,
  limits: &Limits,
) -> Result<(TlsStream<S>, TlsFacts), String>
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let accept = TlsAcceptor::from(config).accept(stream);
  let stream = timeout(limits.header_timeout, accept)
    .await
    .map_err(|_| "no TLS handshake in time".to_owned())?
    .map_err(|error| format!("TLS: {error}"))?;
  let (_, connection) = stream.get_ref();
  tls.counts.add(connection);
  let host = connection.server_name().map(str::to_ascii_lowercase);
  let certificate = connection.peer_certificates().and_then(<[_]>::first);
  let facts = TlsFacts {
    version: match connection.protocol_version() {
      Some(ProtocolVersion::TLSv1_3) => "1.3",
      _ => "1.2",
    },
    alpn: connection
      .alpn_protocol()
      .map(|name| String::from_utf8_lossy(name).into_owned()),
    post_quantum: connection
      .negotiated_key_exchange_group()
      .is_some_and(|group| is_post_quantum(group.name())),
    certificates: tls.certificates(host.as_deref()),
    client: certificate.and_then(|certificate| certificate_header(certificate)),
    identity: certificate.and_then(|certificate| Identity::of(certificate)),
    host,
  };
  Ok((stream, facts))
}

/// Cuts a client that stops reading its answer.
fn with_write_limit<S>(stream: S, limit: Duration) -> Pin<Box<TimeoutStream<S>>>
where
  S: AsyncRead + AsyncWrite,
{
  let mut stream = TimeoutStream::new(stream);
  stream.set_write_timeout(Some(limit));
  Box::pin(stream)
}

/// Looks at the first bytes without taking them.
async fn starts_http2(stream: &TcpStream) -> bool {
  const START: &[u8] = b"PRI * HTTP/2.0";
  let mut bytes = [0; START.len()];
  loop {
    let count = stream.peek(&mut bytes).await.unwrap_or(0);
    let bytes = bytes.get(..count).unwrap_or_default();
    if count == 0 || !START.starts_with(bytes) {
      return false;
    }
    if count == START.len() {
      return true;
    }
    // The rest is on its way.
    sleep(Duration::from_millis(5)).await;
  }
}

/// The requests of one HTTP/2 connection, to notice when it has nothing to do.
#[derive(Default)]
struct Work {
  active: AtomicUsize,
  since_last_look: AtomicBool,
}

/// One request. Dropping it ends it.
struct Busy(Arc<Work>);

impl Busy {
  fn new(work: &Arc<Work>) -> Self {
    work.active.fetch_add(1, Ordering::AcqRel);
    work.since_last_look.store(true, Ordering::Release);
    Self(Arc::clone(work))
  }
}

impl Drop for Busy {
  fn drop(&mut self) {
    self.0.since_last_look.store(true, Ordering::Release);
    self.0.active.fetch_sub(1, Ordering::AcqRel);
  }
}

impl Work {
  fn is_idle(&self) -> bool {
    !self.since_last_look.swap(false, Ordering::AcqRel) && self.active.load(Ordering::Acquire) == 0
  }
}

async fn speak_http<S>(stream: S, http2: bool, limits: &Limits, gateway: Arc<Gateway>, ends: Ends)
where
  S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let mut have_to_leave = pin!(ends.have_to_leave());
  let (ends, work) = (Arc::new(ends), Arc::new(Work::default()));
  let service = {
    let work = Arc::clone(&work);
    service_fn(move |request: Request<Incoming>| {
      let (gateway, ends) = (Arc::clone(&gateway), Arc::clone(&ends));
      let busy = Arc::new(Busy::new(&work));
      async move {
        let request = request.map(|body| body.map_err(Into::into).boxed_unsync());
        // hyper moves this future around, and in a box that is cheap.
        let response = respond(&gateway, ends, request, Arc::clone(&busy) as Arc<_>);
        let response = Box::pin(response).await;
        Ok::<_, Infallible>(response.map(|body| hold(body, busy)))
      }
    })
  };
  let builder = http_builder(http2, limits);
  let mut connection = pin!(builder.serve_connection_with_upgrades(TokioIo::new(stream), service));
  let mut leaving = false;
  loop {
    tokio::select! {
      // Errors here are clients that leave or send nonsense, which isn't worth a line each.
      _ = connection.as_mut() => return,
      () = have_to_leave.as_mut(), if !leaving => leaving = true,
      // HTTP/1 has its own limit for the next request.
      () = sleep(limits.idle_timeout), if http2 && !leaving => leaving = work.is_idle(),
    }
    if leaving {
      connection.as_mut().graceful_shutdown();
    }
  }
}

/// Answers one request, whatever protocol it came with.
pub async fn respond(
  gateway: &Gateway,
  ends: Arc<Ends>,
  request: Request<Body>,
  guard: Guard,
) -> Response<Body> {
  if let Some(text) = gateway.challenges.answer(request.uri().path()) {
    return plain_answer(text);
  }
  let alt_svc = ends.alt_svc.clone().filter(|_| ends.tls.is_some());
  let mut response = answer(gateway.snapshot(), ends, request, guard).await;
  if let Some(alt_svc) = alt_svc {
    let headers = response.headers_mut();
    headers.entry(header::ALT_SVC).or_insert(alt_svc);
  }
  response
}

fn http_builder(http2: bool, limits: &Limits) -> Builder<TokioExecutor> {
  let mut builder = Builder::new(TokioExecutor::new());
  builder
    .http1()
    .timer(TokioTimer::new())
    .header_read_timeout(limits.header_timeout)
    .max_buf_size(LARGEST_HEAD);
  builder
    .http2()
    .timer(TokioTimer::new())
    .max_header_list_size(LARGEST_HEAD_HTTP2)
    .max_concurrent_streams(MOST_STREAMS)
    // Clients that open requests only to cancel them again.
    .max_pending_accept_reset_streams(MOST_CANCELLED)
    .max_local_error_reset_streams(MOST_ERRORS)
    .initial_stream_window_size(STREAM_WINDOW)
    .initial_connection_window_size(CONNECTION_WINDOW)
    .max_send_buf_size(SEND_BUFFER)
    .keep_alive_interval(PING_EVERY)
    .keep_alive_timeout(PING_TIMEOUT)
    .enable_connect_protocol();
  if http2 {
    builder.http2_only()
  } else {
    builder.http1_only()
  }
}
