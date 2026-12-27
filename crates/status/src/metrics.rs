//! The address where Prometheus gets the numbers.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use limentin_base::Level;
use limentin_http::{Body, full};
use limentin_stream::Sockets;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const EVERY: Duration = Duration::from_secs(1);
const TIMEOUT: Duration = Duration::from_secs(10);
/// Of those who read the metrics.
const CONNECTIONS: usize = 32;

/// Writes the page. `None` once the gateway is gone.
pub type Text = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// The open address of the metrics. Dropping it closes the address.
pub struct Metrics {
  pub address: SocketAddr,
  pub local: SocketAddr,
  task: JoinHandle<()>,
}

impl Drop for Metrics {
  fn drop(&mut self) {
    self.task.abort();
  }
}

impl Metrics {
  /// # Errors
  /// When the address can't be opened.
  pub async fn open(address: SocketAddr, sockets: &Sockets, text: Text) -> Result<Self, String> {
    let wrong = |error: std::io::Error| format!("metrics on {address}: {error}");
    let listener = sockets.metrics(address).await.map_err(wrong)?;
    let local = listener.local_addr().map_err(wrong)?;
    Ok(Self {
      address,
      local,
      task: tokio::spawn(answer_all(listener, text)),
    })
  }
}

async fn answer_all(listener: TcpListener, text: Text) {
  let places = Arc::new(Semaphore::new(CONNECTIONS));
  while let Ok(place) = Arc::clone(&places).acquire_owned().await {
    let stream = match listener.accept().await {
      Ok((stream, _)) => stream,
      Err(error) => {
        Level::Error.log(&format!("metrics: {error}"));
        sleep(EVERY).await;
        continue;
      }
    };
    let text = Arc::clone(&text);
    tokio::spawn(async move {
      let service = service_fn(|request: Request<Incoming>| {
        let answer = answer(&text, &request);
        async move { Ok::<_, Infallible>(answer) }
      });
      let serve = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(TIMEOUT)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service);
      let _ = timeout(TIMEOUT * 2, serve).await;
      drop(place);
    });
  }
}

fn answer(text: &Text, request: &Request<Incoming>) -> Response<Body> {
  let is_known = request.method() == Method::GET && request.uri().path() == "/metrics";
  let Some(text) = is_known.then(|| text()).flatten() else {
    let mut response = Response::new(full("the metrics are at /metrics\n"));
    *response.status_mut() = StatusCode::NOT_FOUND;
    return response;
  };
  let mut response = Response::new(full(text));
  let kind = HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8");
  response.headers_mut().insert(header::CONTENT_TYPE, kind);
  response
}
