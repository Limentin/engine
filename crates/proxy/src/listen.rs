use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use limentin_base::{QuietLog, log};
use limentin_client::{is_trusted, read_header};
use limentin_config::{Limits, Listener};
use limentin_http::hold;
use limentin_tls::{Identity, is_post_quantum};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_io_timeout::TimeoutStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ProtocolVersion;

use crate::forward::{Ends, TlsFacts, answer, certificate_header};
use crate::gateway::Gateway;
use crate::reply::plain_answer;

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
}

impl Places {
  pub fn new(size: usize) -> Self {
    let size = size.min(Semaphore::MAX_PERMITS);
    Self {
      semaphore: Arc::new(Semaphore::new(size)),
      size: Mutex::new(size),
    }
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

  fn try_take(&self) -> Option<OwnedSemaphorePermit> {
    Arc::clone(&self.semaphore).try_acquire_owned().ok()
  }
}

/// Opens one address with its options.
pub fn open(options: &Listener) -> io::Result<TcpListener> {
  let address = options.address;
  let open = || {
    let socket = if address.is_ipv4() {
      TcpSocket::new_v4()?
    } else {
      TcpSocket::new_v6()?
    };
    // Or a restart would have to wait for the last connections to be forgotten.
    socket.set_reuseaddr(true)?;
    if let Some(size) = options.receive_buffer {
      socket.set_recv_buffer_size(size)?;
    }
    if let Some(size) = options.send_buffer {
      socket.set_send_buffer_size(size)?;
    }
    socket.set_keepalive(options.keepalive)?;
    socket.bind(address)?;
    socket.listen(options.backlog)
  };
  open().map_err(|error: io::Error| io::Error::new(error.kind(), format!("{address}: {error}")))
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
    let mut outdated = self.outdated.clone();
    async move {
      let outdated = async {
        match &mut outdated {
          Some(outdated) => drop(outdated.wait_for(|outdated| *outdated).await),
          None => std::future::pending().await,
        }
      };
      tokio::select! {
        _ = stopping.wait_for(|stop| *stop) => {}
        () = outdated => {}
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
  let mut ends = Ends {
    listen: address,
    local: stream.local_addr().unwrap_or(address),
    client: peer,
    private_link: None,
    tls: None,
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
  // The connection may live long. It must not keep an old config alive.
  drop(snapshot);

  let Some(tls) = tls else {
    // Without TLS, only the first bytes of a client say which version it speaks.
    let http2 = http2
      && timeout(limits.header_timeout, starts_http2(&stream))
        .await
        .map_err(|_| "it says nothing".to_owned())?;
    let stream = with_write_limit(stream, limits.idle_timeout);
    speak_http(stream, http2, &limits, gateway, ends).await;
    return Ok(());
  };
  let acceptor = TlsAcceptor::from(Arc::clone(&tls.config));
  let stream = with_write_limit(stream, limits.idle_timeout);
  let stream = timeout(limits.header_timeout, acceptor.accept(stream))
    .await
    .map_err(|_| "no TLS handshake in time".to_owned())?
    .map_err(|error| format!("TLS: {error}"))?;
  let (_, connection) = stream.get_ref();
  tls.counts.add(connection);
  let http2 = connection.alpn_protocol() == Some(b"h2");
  let host = connection.server_name().map(str::to_ascii_lowercase);
  let certificate = connection.peer_certificates().and_then(<[_]>::first);
  ends.tls = Some(TlsFacts {
    version: match connection.protocol_version() {
      Some(ProtocolVersion::TLSv1_3) => "1.3",
      _ => "1.2",
    },
    post_quantum: connection
      .negotiated_key_exchange_group()
      .is_some_and(|group| is_post_quantum(group.name())),
    certificates: tls.certificates(host.as_deref()),
    client: certificate.and_then(|certificate| certificate_header(certificate)),
    identity: certificate.and_then(|certificate| Identity::of(certificate)),
    host,
  });
  speak_http(stream, http2, &limits, gateway, ends).await;
  Ok(())
}

/// Cuts a client that stops reading its answer.
fn with_write_limit(stream: TcpStream, limit: Duration) -> Pin<Box<TimeoutStream<TcpStream>>> {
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
    service_fn(move |request| {
      let snapshot = gateway.snapshot();
      let ends = Arc::clone(&ends);
      let busy = Arc::new(Busy::new(&work));
      let challenge = gateway.challenges.answer(request.uri().path());
      async move {
        if let Some(text) = challenge {
          return Ok::<_, Infallible>(plain_answer(text));
        }
        // hyper moves this future around, and in a box that is cheap.
        let response = answer(snapshot, ends, request, Arc::clone(&busy) as Arc<_>);
        let response = Box::pin(response).await;
        Ok(response.map(|body| hold(body, busy)))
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
