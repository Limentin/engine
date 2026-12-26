use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::{GracefulShutdown, Watcher};
use limentin_base::log;
use limentin_config::Config;
use limentin_upstream::{Backends, Pools};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_io_timeout::TimeoutStream;

use crate::forward::{Snapshot, answer};

/// The largest head of a request, in bytes.
const LARGEST_HEAD: usize = 64 * 1024;
/// After an error that waiting may cure, such as too many open files.
const PAUSE: Duration = Duration::from_millis(100);

/// The gateway with its addresses open, ready to run.
pub struct Proxy {
  snapshot: Arc<Snapshot>,
  /// The address in the config, which finds the virtual servers, and the socket.
  listeners: Vec<(SocketAddr, TcpListener)>,
}

impl Proxy {
  /// Opens every address of the config, or none.
  ///
  /// # Errors
  /// When an address can't be opened. The message says which one.
  pub async fn bind(config: Config) -> io::Result<Self> {
    let addresses: BTreeSet<SocketAddr> = config
      .virtual_servers
      .iter()
      .map(|server| server.listen)
      .collect();
    let mut listeners = Vec::new();
    for address in addresses {
      let listener = TcpListener::bind(address)
        .await
        .map_err(|error| io::Error::new(error.kind(), format!("{address}: {error}")))?;
      listeners.push((address, listener));
    }
    let pools = Pools::new(&config.pools);
    let backends = Backends::new(&config.limits);
    Ok(Self {
      snapshot: Arc::new(Snapshot {
        config,
        pools,
        backends,
      }),
      listeners,
    })
  }

  /// The real addresses, also when the config asks for port 0.
  ///
  /// # Errors
  /// When the system can't say.
  pub fn addresses(&self) -> io::Result<Vec<SocketAddr>> {
    self
      .listeners
      .iter()
      .map(|(_, listener)| listener.local_addr())
      .collect()
  }

  /// Serves until `stop` ends. Then open requests get some time to finish.
  pub async fn run(self, stop: impl Future<Output = ()>) {
    let limits = self.snapshot.config.limits.clone();
    let places = Arc::new(Semaphore::new(
      limits.connections.min(Semaphore::MAX_PERMITS),
    ));
    let open = Arc::new(GracefulShutdown::new());
    let mut accepting = JoinSet::new();
    for (address, listener) in self.listeners {
      let snapshot = Arc::clone(&self.snapshot);
      accepting.spawn(accept(
        listener,
        address,
        snapshot,
        Arc::clone(&places),
        Arc::clone(&open),
      ));
    }
    stop.await;
    accepting.shutdown().await;
    // The tasks that accepted connections are gone, so this is the last one that holds it.
    let Some(open) = Arc::into_inner(open) else {
      return;
    };
    if timeout(limits.shutdown_timeout, open.shutdown())
      .await
      .is_err()
    {
      log("some requests did not finish in time and were cut");
    }
  }
}

async fn accept(
  listener: TcpListener,
  address: SocketAddr,
  snapshot: Arc<Snapshot>,
  places: Arc<Semaphore>,
  open: Arc<GracefulShutdown>,
) {
  // The place comes first: a connection we can't serve yet waits in the system's queue.
  while let Ok(place) = Arc::clone(&places).acquire_owned().await {
    let (stream, client) = loop {
      match listener.accept().await {
        Ok(accepted) => break accepted,
        Err(error) => {
          log(&format!(
            "{address}: could not accept a connection: {error}"
          ));
          sleep(PAUSE).await;
        }
      }
    };
    let snapshot = Arc::clone(&snapshot);
    let watcher = open.watcher();
    tokio::spawn(async move {
      serve(stream, address, client, snapshot, watcher).await;
      drop(place);
    });
  }
}

async fn serve(
  stream: TcpStream,
  address: SocketAddr,
  client: SocketAddr,
  snapshot: Arc<Snapshot>,
  watcher: Watcher,
) {
  let _ = stream.set_nodelay(true);
  let limits = &snapshot.config.limits;
  let mut stream = TimeoutStream::new(stream);
  // A client that stops reading its answer.
  stream.set_write_timeout(Some(limits.idle_timeout));
  let service = service_fn(|request| answer(&snapshot, address, client, request));
  let connection = http1::Builder::new()
    .timer(TokioTimer::new())
    .header_read_timeout(limits.header_timeout)
    .max_buf_size(LARGEST_HEAD)
    .serve_connection(TokioIo::new(Box::pin(stream)), service);
  // Errors here are clients that leave or send nonsense, which isn't worth a line each.
  let _ = pin!(watcher.watch(connection)).await;
}
