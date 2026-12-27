//! What the gateway tells others by itself: traces for a collector.

use std::net::SocketAddr;
use std::sync::Weak;
use std::time::Duration;

use http::uri::PathAndQuery;
use http::{Request, StatusCode, header};
use limentin_base::QuietLog;
use limentin_http::full;
use limentin_observe::export;
use tokio::time::{sleep, timeout};

use crate::exchange::{Exchange, Way};
use crate::gateway::Gateway;
use crate::reply::Failure;
use crate::snapshot::Snapshot;

const EVERY: Duration = Duration::from_secs(1);
const TIMEOUT: Duration = Duration::from_secs(10);

/// Sends the traces, and ends sessions in the logs.
pub async fn tell_again_and_again(gateway: Weak<Gateway>) {
  let quiet = QuietLog::default();
  loop {
    sleep(EVERY).await;
    let Some(snapshot) = gateway.upgrade().map(|gateway| gateway.snapshot()) else {
      return;
    };
    snapshot.observer.logs.look_after();
    if let Err(error) = send_spans(&snapshot).await {
      quiet.error(&format!("traces: {error}"));
    }
  }
}

pub async fn send_spans(snapshot: &Snapshot) -> Result<(), String> {
  let spans = snapshot.observer.spans.take();
  let Some(traces) = snapshot
    .config
    .traces
    .as_ref()
    .filter(|_| !spans.is_empty())
  else {
    return Ok(());
  };
  let result = send(snapshot, traces, export(&traces.service, &spans)).await;
  if result.is_err() {
    // Keeping them would only make the next message larger.
    snapshot.observer.spans.lose(spans.len());
  }
  result
}

async fn send(
  snapshot: &Snapshot,
  traces: &limentin_config::Traces,
  text: String,
) -> Result<(), String> {
  let wrong = |error: http::Error| error.to_string();
  let path: PathAndQuery = traces
    .path
    .parse()
    .map_err(|error| wrong(http::Error::from(error)))?;
  let request = Request::post(path.clone())
    .header(header::HOST, traces.pool.as_str())
    .header(header::CONTENT_TYPE, "application/json")
    .header(header::CONTENT_LENGTH, text.len());
  let (parts, ()) = request.body(()).map_err(wrong)?.into_parts();
  let own = SocketAddr::from(([127, 0, 0, 1], 0));
  let way = Way {
    client: own,
    local: own,
    idle: TIMEOUT,
    only: None,
    one_try: None,
    websocket: false,
    trace: None,
  };
  let exchange = Exchange::new(snapshot, &traces.pool, &parts, &path, full(text), way);
  let exchange = exchange.ok_or("its pool is gone")?;
  let nobody = Failure::new(StatusCode::SERVICE_UNAVAILABLE, "no collector is up");
  let run = timeout(TIMEOUT, exchange.run(nobody)).await;
  let (answer, _taken) = run
    .map_err(|_| "no answer in time")?
    .map_err(|failure| failure.text)?;
  match answer.status() {
    status if status.is_success() => Ok(()),
    status => Err(format!("the collector answers with status {status}")),
  }
}
