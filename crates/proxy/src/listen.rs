use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use limentin_base::{QuietLog, log};
use limentin_client::{end_tls, is_trusted, read_header};
use limentin_config::{Limits, Listener, Protocol};
use limentin_http::{Body, hold};
use limentin_workers::Worker;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_io_timeout::TimeoutStream;

use crate::forward::{Ends, Guard, answer};
use crate::gateway::Gateway;
use crate::reply::{Silence, plain_answer};
use crate::{devices, lane, streams, tunnels};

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
/// How long an HTTP/1 client without a request may still send its next one when a listener stops.
/// The answer tells it to leave. Without this, the request could meet a closing connection.
const LAST_REQUEST: Duration = Duration::from_secs(2);
/// After an error that waiting may cure, such as too many open files.
const PAUSE: Duration = Duration::from_millis(100);
/// To look for connections that the system accepted before we closed the address.
const LAST_LOOK: Duration = Duration::from_millis(10);

const START_OF_HTTP2: &[u8] = b"PRI * HTTP/2.0";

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
    let address = options.address;
    let task = match limentin_workers::least_busy() {
      None => tokio::spawn(run(listener, address, gateway, stopped)),
      Some(worker) => {
        let listener = listener.into_std()?;
        worker.spawn(async move {
          match TcpListener::from_std(listener) {
            Ok(listener) => run(listener, address, gateway, stopped).await,
            Err(error) => log(&format!("{address}: {error}")),
          }
        })
      }
    };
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
    let work = async move |stream| {
      if let Err(error) = serve(stream, address, peer, gateway, held).await {
        quiet.log(&format!("{address}: refused {peer}: {error}"));
      }
    };
    let worker = limentin_workers::least_busy();
    let load = worker.map(Worker::load);
    let Some(worker) = worker.filter(|worker| !worker.is_this_thread()) else {
      tokio::spawn(async move {
        work(stream).await;
        drop(load);
      });
      return;
    };
    // A socket belongs to the thread that waits for it.
    let Ok(stream) = stream.into_std() else {
      return;
    };
    worker.spawn(async move {
      if let Ok(stream) = TcpStream::from_std(stream) {
        work(stream).await;
      }
      drop(load);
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
  let address = snapshot.config.nearest(Protocol::Tcp, address, local);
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
  if snapshot
    .config
    .streams_at(Protocol::Tcp, address)
    .next()
    .is_some()
  {
    let (between, outdated) = (streams::between(&ends), ends.is_outdated());
    let house: Arc<dyn limentin_streams::House> = Arc::clone(&gateway) as _;
    let let_in = limentin_streams::let_in(stream, between, outdated, snapshot, house);
    let door = Box::pin(let_in).await?;
    return match (door, tls) {
      (limentin_streams::Door::Http(stream), Some(tls)) => {
        speak_https(stream, &tls, &limits, gateway, ends).await
      }
      _ => Ok(()),
    };
  }
  if let Some(service) = snapshot.devices.at(address).cloned() {
    return Box::pin(devices::let_in(stream, snapshot, service, ends)).await;
  }
  if let Some(proxy) = snapshot
    .proxies
    .at(address)
    .filter(|one| one.needs_a_look())
  {
    let let_in = tunnels::let_in(stream, Arc::clone(&snapshot), Arc::clone(proxy), &ends);
    match Box::pin(let_in).await? {
      Some(speaks_http) => stream = speaks_http,
      None => return Ok(()),
    }
  }
  let relay = snapshot.doors.with_relay(address);
  // The connection may live long. It must not keep an old config alive.
  drop(snapshot);

  let Some(tls) = tls else {
    if let Some(door) = relay {
      let stream = with_write_limit(stream, limits.idle_timeout);
      let speak = speak_http_or_relay(stream, http2, &limits, gateway, ends, door);
      return Box::pin(speak).await;
    }
    if let Some(again) = lane::go(stream, in_lane(&limits), &gateway, &ends).await {
      // Without TLS, only the first bytes of a client say which version it speaks.
      let http2 = http2 && again.first().starts_with(START_OF_HTTP2);
      let stream = again.map(|stream| with_write_limit(stream, limits.idle_timeout));
      Box::pin(speak_http(stream, http2, &limits, gateway, ends)).await;
    }
    return Ok(());
  };
  // A connection that only waits keeps this future. In a box, one without TLS takes half as much.
  Box::pin(speak_https(stream, &tls, &limits, gateway, ends)).await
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
  let (stream, facts) =
    end_tls(stream, Arc::clone(&tls.config), tls, limits.header_timeout).await?;
  let http2 = facts.alpn.as_deref() == Some("h2");
  let speaks_http = facts.alpn.is_some();
  ends.tls = Some(facts);
  let relay = gateway.snapshot().doors.with_relay(ends.listen);
  if let Some(door) = relay.filter(|_| !speaks_http) {
    let speak = speak_http_or_relay(stream, false, limits, gateway, ends, door);
    return Box::pin(speak).await;
  }
  if http2 {
    Box::pin(speak_http(stream, http2, limits, gateway, ends)).await;
  } else if let Some(again) = lane::go(stream, in_lane(limits), &gateway, &ends).await {
    Box::pin(speak_http(again, http2, limits, gateway, ends)).await;
  }
  Ok(())
}

fn in_lane(limits: &Limits) -> limentin_lane::Limits {
  limentin_lane::Limits {
    head: limits.header_timeout,
    last_request: LAST_REQUEST.min(limits.shutdown_timeout / 3),
  }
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

/// Cuts a client that stops reading its answer.
fn with_write_limit<S>(stream: S, limit: Duration) -> Pin<Box<TimeoutStream<S>>>
where
  S: AsyncRead + AsyncWrite,
{
  let mut stream = TimeoutStream::new(stream);
  stream.set_write_timeout(Some(limit));
  Box::pin(stream)
}

/// The requests of one connection, to notice when it has nothing to do.
#[derive(Default)]
struct Work {
  active: AtomicUsize,
  since_last_look: AtomicBool,
  is_ending: AtomicBool,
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
  let have_to_leave = ends.have_to_leave();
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
        let mut response = Box::pin(response).await;
        let is_last = busy.0.is_ending.load(Ordering::Acquire) || gateway.is_leaving();
        if is_last && response.status() != StatusCode::SWITCHING_PROTOCOLS {
          let headers = response.headers_mut();
          headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        // An error ends the connection, or the stream of HTTP/2.
        match response.extensions().get::<Silence>() {
          Some(silence) => Err(*silence),
          None => Ok(response.map(|body| hold(body, busy))),
        }
      }
    })
  };
  let builder = http_builder(http2, limits);
  let mut connection = pin!(builder.serve_connection_with_upgrades(TokioIo::new(stream), service));
  let mut have_to_leave = pin!(async {
    have_to_leave.await;
    // HTTP/2 has words for this.
    if !http2 {
      work.is_ending.store(true, Ordering::Release);
      sleep(LAST_REQUEST.min(limits.shutdown_timeout / 3)).await;
    }
  });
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
  let snapshot = gateway.snapshot();
  if let Some(proxy) = snapshot.proxies.at(ends.listen) {
    return Box::pin(tunnels::answer(&snapshot, proxy, ends, request, guard)).await;
  }
  if let Some(text) = gateway.challenges.answer(request.uri().path()) {
    return plain_answer(text);
  }
  let alt_svc = ends.alt_svc.clone().filter(|_| ends.tls.is_some());
  let mut response = answer(snapshot, ends, request, guard).await;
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
