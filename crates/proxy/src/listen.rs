use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::{GracefulShutdown, Watcher};
use limentin_base::{QuietLog, log};
use limentin_client::{is_trusted, read_header};
use limentin_config::Listener;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_io_timeout::TimeoutStream;

use crate::forward::{Ends, answer};
use crate::gateway::Gateway;

/// The largest head of a request, in bytes.
const LARGEST_HEAD: usize = 64 * 1024;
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
  let open = GracefulShutdown::new();
  let quiet = Arc::new(QuietLog::default());
  loop {
    // The place comes first: a connection we can't serve yet waits in the system's queue.
    let accept = async {
      let place = gateway.places.take().await;
      (listener.accept().await, place)
    };
    let (accepted, place) = tokio::select! {
      _ = &mut stopped => break,
      accepted = accept => accepted,
    };
    match accepted {
      Ok((stream, peer)) => {
        spawn(
          stream,
          address,
          peer,
          &gateway,
          open.watcher(),
          place,
          &quiet,
        );
      }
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
    let Some(place) = gateway.places.try_take() else {
      break;
    };
    spawn(
      stream,
      address,
      peer,
      &gateway,
      open.watcher(),
      Some(place),
      &quiet,
    );
  }
  drop(listener);
  open.shutdown().await;
}

fn spawn(
  stream: TcpStream,
  address: SocketAddr,
  peer: SocketAddr,
  gateway: &Arc<Gateway>,
  watcher: Watcher,
  place: Option<OwnedSemaphorePermit>,
  quiet: &Arc<QuietLog>,
) {
  let gateway = Arc::clone(gateway);
  let quiet = Arc::clone(quiet);
  tokio::spawn(async move {
    if let Err(error) = serve(stream, address, peer, &gateway, watcher).await {
      quiet.log(&format!("{address}: refused {peer}: {error}"));
    }
    drop(place);
  });
}

async fn serve(
  mut stream: TcpStream,
  address: SocketAddr,
  peer: SocketAddr,
  gateway: &Gateway,
  watcher: Watcher,
) -> Result<(), String> {
  let _ = stream.set_nodelay(true);
  let snapshot = gateway.snapshot();
  let limits = &snapshot.config.limits;
  let local = stream.local_addr().unwrap_or(address);
  let mut client = peer;
  let options = snapshot
    .config
    .listeners
    .iter()
    .find(|listener| listener.address == address);
  if options.is_some_and(|options| options.proxy_protocol) {
    if !is_trusted(&snapshot.config.trusted_proxies, peer.ip()) {
      return Err("it is not a trusted proxy".to_owned());
    }
    match timeout(limits.header_timeout, read_header(&mut stream)).await {
      Ok(Ok(Some(named))) => client = named,
      Ok(Ok(None)) => {}
      Ok(Err(error)) => return Err(error.to_string()),
      Err(_) => return Err("no PROXY protocol header in time".to_owned()),
    }
  }
  let mut stream = TimeoutStream::new(stream);
  // A client that stops reading its answer.
  stream.set_write_timeout(Some(limits.idle_timeout));
  let header_timeout = limits.header_timeout;
  // The connection may live long. It must not keep an old config alive.
  drop(snapshot);
  let ends = Ends {
    listen: address,
    local,
    client,
  };
  let service = service_fn(|request| {
    let snapshot = gateway.snapshot();
    async move { answer(&snapshot, ends, request).await }
  });
  let connection = http1::Builder::new()
    .timer(TokioTimer::new())
    .header_read_timeout(header_timeout)
    .max_buf_size(LARGEST_HEAD)
    .serve_connection(TokioIo::new(Box::pin(stream)), service);
  // Errors here are clients that leave or send nonsense, which isn't worth a line each.
  let _ = pin!(watcher.watch(connection)).await;
  Ok(())
}
