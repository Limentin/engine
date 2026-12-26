//! What the gateway tells others by itself: metrics for Prometheus, traces for a collector.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::Duration;

use http::uri::PathAndQuery;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use limentin_base::{QuietLog, log};
use limentin_http::{Body, full};
use limentin_observe::{Page, export};
use limentin_plugin_host::Numbers;
use limentin_quic::PeerNumbers;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use crate::exchange::{Exchange, Way};
use crate::gateway::{FilterStatus, Gateway, SignInStatus};
use crate::reply::Failure;
use crate::snapshot::Snapshot;
use limentin_calls::{CallStatus, StreamStatus, Sum, WebRtcStatus};

const EVERY: Duration = Duration::from_secs(1);
const TIMEOUT: Duration = Duration::from_secs(10);
/// Of those who read the metrics.
const CONNECTIONS: usize = 32;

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
  pub async fn open(address: SocketAddr, gateway: Weak<Gateway>) -> Result<Self, String> {
    let wrong = |error: std::io::Error| format!("metrics on {address}: {error}");
    let listener = TcpListener::bind(address).await.map_err(wrong)?;
    let local = listener.local_addr().map_err(wrong)?;
    Ok(Self {
      address,
      local,
      task: tokio::spawn(answer_all(listener, gateway)),
    })
  }
}

async fn answer_all(listener: TcpListener, gateway: Weak<Gateway>) {
  let places = Arc::new(Semaphore::new(CONNECTIONS));
  while let Ok(place) = Arc::clone(&places).acquire_owned().await {
    let stream = match listener.accept().await {
      Ok((stream, _)) => stream,
      Err(error) => {
        log(&format!("metrics: {error}"));
        sleep(EVERY).await;
        continue;
      }
    };
    let gateway = Weak::clone(&gateway);
    tokio::spawn(async move {
      let service = service_fn(|request: Request<Incoming>| {
        let gateway = gateway.upgrade();
        async move { Ok::<_, Infallible>(answer(gateway.as_deref(), &request)) }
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

fn answer(gateway: Option<&Gateway>, request: &Request<Incoming>) -> Response<Body> {
  let is_known = request.method() == Method::GET && request.uri().path() == "/metrics";
  let Some(gateway) = gateway.filter(|_| is_known) else {
    let mut response = Response::new(full("the metrics are at /metrics\n"));
    *response.status_mut() = StatusCode::NOT_FOUND;
    return response;
  };
  let mut response = Response::new(full(page(gateway)));
  let kind = HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8");
  response.headers_mut().insert(header::CONTENT_TYPE, kind);
  response
}

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
fn http3_to_backends(page: &mut Page, snapshot: &Snapshot) {
  let pools: Vec<_> = snapshot
    .config
    .pools
    .iter()
    .filter_map(|pool| {
      let quic = snapshot.backend(&pool.name)?.quic.as_ref()?;
      Some((pool.name.as_str(), quic.peers.numbers()))
    })
    .collect();
  type Value = fn(&PeerNumbers) -> u64;
  let all: [(&str, &str, &str, Value); 3] = [
    (
      "pool_http3_connections",
      "gauge",
      "HTTP/3 connections to the servers that are open.",
      |numbers| numbers.connections as u64,
    ),
    (
      "pool_http3_requests_total",
      "counter",
      "Requests that went to the servers over HTTP/3.",
      |numbers| numbers.requests,
    ),
    (
      "pool_http3_fallbacks_total",
      "counter",
      "Requests that found no HTTP/3 connection.",
      |numbers| numbers.fallbacks,
    ),
  ];
  for (name, kind, help, value) in all {
    for (pool, numbers) in &pools {
      page.add(name, kind, help, &[("pool", pool)], value(numbers) as f64);
    }
  }
}

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
fn calls(page: &mut Page, all: &[WebRtcStatus]) {
  type Value = fn(&WebRtcStatus) -> f64;
  let plain: [(&str, &str, &str, Value); 4] = [
    ("calls_active", "gauge", "Calls that go on.", |one| {
      one.calls.len() as f64
    }),
    ("calls_total", "counter", "Calls since the start.", |one| {
      one.announced as f64
    }),
    (
      "relays_active",
      "gauge",
      "Connections of clients without UDP.",
      |one| one.relays as f64,
    ),
    (
      "client_seconds",
      "gauge",
      "The way to the client and back, usual for the calls that go on.",
      |one| mean(one.calls.iter().filter_map(|call| call.client_ms)) / 1e3,
    ),
  ];
  for (name, kind, help, value) in plain {
    for one in all {
      let labels = [("webrtc", one.name.as_str())];
      page.add(&format!("webrtc_{name}"), kind, help, &labels, value(one));
    }
  }
  type Number = fn(&Sum) -> u64;
  let sums: [(&str, &str, Number); 4] = [
    ("bytes_total", "Bytes of calls.", |sum| sum.bytes),
    ("packets_total", "Packets of media.", |sum| sum.packets),
    (
      "packets_lost_total",
      "Packets of media that never came to the gateway.",
      |sum| sum.lost,
    ),
    (
      "packets_late_total",
      "Packets of media behind a later one.",
      |sum| sum.late,
    ),
  ];
  for (name, help, number) in sums {
    for one in all {
      for (way, sum) in [
        ("from_client", &one.from_client),
        ("to_client", &one.to_client),
      ] {
        let labels = [("webrtc", one.name.as_str()), ("way", way)];
        let number = number(sum) as f64;
        page.add(&format!("webrtc_{name}"), "counter", help, &labels, number);
      }
    }
  }
  for one in all {
    type Streams = fn(&CallStatus) -> &[StreamStatus];
    let ways: [(&str, Streams); 2] = [
      ("from_client", |call| &call.from_client),
      ("to_client", |call| &call.to_client),
    ];
    for (way, streams) in ways {
      let streams = one.calls.iter().flat_map(streams);
      let jitter = mean(streams.filter_map(|stream| stream.jitter_ms)) / 1e3;
      let help = "How unevenly media comes to the gateway, usual for the streams that go on.";
      let labels = [("webrtc", one.name.as_str()), ("way", way)];
      page.add("webrtc_jitter_seconds", "gauge", help, &labels, jitter);
    }
  }
  for one in all {
    for (reason, number) in &one.dropped {
      let help = "Datagrams from addresses without a call.";
      let labels = [("webrtc", one.name.as_str()), ("reason", *reason)];
      let name = "webrtc_dropped_total";
      page.add(name, "counter", help, &labels, *number as f64);
    }
  }
}

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
fn plugins(page: &mut Page, snapshot: &Snapshot) {
  let configs = snapshot.config.plugins.iter();
  let all = configs.filter_map(|config| snapshot.plugins.get(&config.name));
  let all: Vec<_> = all
    .map(|plugin| (plugin.name().as_str(), plugin.numbers()))
    .collect();
  type Value = fn(&Numbers) -> f64;
  let plain: [(&str, &str, &str, Value); 6] = [
    (
      "steps_total",
      "counter",
      "Times that it was asked.",
      |one| one.steps as f64,
    ),
    (
      "failures_total",
      "counter",
      "Times that it failed or was stopped.",
      |one| one.failures as f64,
    ),
    (
      "seconds_total",
      "counter",
      "Time in it, with what it waited for.",
      |one| one.seconds,
    ),
    (
      "calls_total",
      "counter",
      "Requests of its own to pools.",
      |one| one.calls as f64,
    ),
    ("copies_active", "gauge", "Copies that are busy.", |one| {
      one.copies as f64
    }),
    ("table_entries", "gauge", "Entries of its table.", |one| {
      one.table_entries as f64
    }),
  ];
  for (name, kind, help, value) in plain {
    for (plugin, one) in &all {
      let name = format!("plugin_{name}");
      page.add(&name, kind, help, &[("plugin", plugin)], value(one));
    }
  }
  for (plugin, one) in &all {
    for (counter, number) in &one.counters {
      let labels = [("plugin", *plugin), ("counter", counter.as_str())];
      let help = "What plugins count themselves.";
      page.add(
        "plugin_count_total",
        "counter",
        help,
        &labels,
        *number as f64,
      );
    }
  }
}

fn mean(numbers: impl Iterator<Item = f64>) -> f64 {
  let (sum, count) = numbers.fold((0.0, 0.0), |(sum, count), one| (sum + one, count + 1.0));
  if count > 0.0 { sum / count } else { 0.0 }
}

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
fn sessions(page: &mut Page, snapshot: &Snapshot) {
  let (totals, gauge, counter) = (&snapshot.observer.sessions, "gauge", "counter");
  let numbers = &totals.numbers;
  let all = [
    (
      "sessions_active",
      gauge,
      "Sessions that are open.",
      &totals.active,
    ),
    (
      "sessions_total",
      counter,
      "Sessions since the start.",
      &totals.sessions,
    ),
    (
      "streams_total",
      counter,
      "Streams that went through.",
      &numbers.streams,
    ),
    (
      "streams_refused_total",
      counter,
      "Streams over the limit of their session.",
      &numbers.refused_streams,
    ),
    (
      "datagrams_total",
      counter,
      "Datagrams that went through.",
      &numbers.datagrams,
    ),
    (
      "datagrams_lost_total",
      counter,
      "Datagrams that were too many or too large.",
      &numbers.lost_datagrams,
    ),
  ];
  for (name, kind, help, number) in all {
    let number = number.load(Ordering::Relaxed) as f64;
    page.add(&format!("webtransport_{name}"), kind, help, &[], number);
  }
  for (way, number) in [
    ("from_client", &numbers.bytes_from_client),
    ("to_client", &numbers.bytes_to_client),
  ] {
    let help = "Bytes in streams and datagrams.";
    let number = number.load(Ordering::Relaxed) as f64;
    page.add(
      "webtransport_bytes_total",
      counter,
      help,
      &[("way", way)],
      number,
    );
  }
}

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
fn caches(page: &mut Page, snapshot: &Snapshot) {
  for cache in snapshot.caches() {
    for (how, count) in cache.counts() {
      let labels = [
        ("cache", cache.config.name.as_str()),
        ("result", how.name()),
      ];
      let help = "Requests by where their answer came from.";
      page.add(
        "cache_requests_total",
        "counter",
        help,
        &labels,
        count as f64,
      );
    }
  }
  type Value = fn(&limentin_cache::Size) -> [f64; 2];
  let all: [(&str, &str, Value); 2] = [
    ("cache_entries", "Answers that are kept.", |size| {
      [size.entries as f64, size.entries_on_disk as f64]
    }),
    ("cache_bytes", "What they take.", |size| {
      [size.bytes as f64, size.bytes_on_disk as f64]
    }),
  ];
  for (name, help, value) in all {
    for cache in snapshot.caches() {
      for (place, number) in ["memory", "disk"].into_iter().zip(value(&cache.size())) {
        let labels = [("cache", cache.config.name.as_str()), ("place", place)];
        page.add(name, "gauge", help, &labels, number);
      }
    }
  }
}

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
fn access(page: &mut Page, snapshot: &Snapshot, sign_ins: &[SignInStatus]) {
  for (kind, name, counts) in snapshot.access.counts() {
    for (result, count) in [
      ("good", &counts.good),
      ("refused", &counts.refused),
      ("unable", &counts.unable),
    ] {
      let labels = [("kind", kind), ("name", name), ("result", result)];
      let help = "Requests whose token, key or session was checked.";
      let count = count.load(Ordering::Relaxed) as f64;
      page.add("access_checks_total", "counter", help, &labels, count);
    }
  }
  for one in sign_ins {
    let labels = [("sign_in", one.name.as_str())];
    let help = "Browsers that are signed in.";
    page.add("sessions", "gauge", help, &labels, one.sessions as f64);
  }
}

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
fn filters(page: &mut Page, snapshot: &Snapshot, filters: &[FilterStatus]) {
  for one in filters {
    for (result, count) in [
      ("clean", one.clean),
      ("found", one.found),
      ("refused", one.refused),
      ("unread", one.unread),
      ("late", one.late),
    ] {
      let labels = [("filter", one.name.as_str()), ("result", result)];
      let help = "Requests that a filter looked at.";
      page.add(
        "filter_requests_total",
        "counter",
        help,
        &labels,
        count as f64,
      );
    }
  }
  for bots in &snapshot.config.bots {
    let Some(part) = snapshot.waf.bots.get(&bots.name) else {
      continue;
    };
    for (result, count) in [
      ("passed", &part.counts.clean),
      ("known", &part.counts.known),
      ("unproven", &part.counts.found),
      ("pretends", &part.counts.refused),
    ] {
      let labels = [("bots", bots.name.as_str()), ("result", result)];
      let help = "Requests by what is known about their client.";
      let count = count.load(Ordering::Relaxed) as f64;
      page.add("bot_checks_total", "counter", help, &labels, count);
    }
  }
}

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
fn page(gateway: &Gateway) -> String {
  let (snapshot, status) = (gateway.snapshot(), gateway.status());
  let mut page = Page::default();
  page.requests(&snapshot.observer.requests());
  page.connections(&snapshot.observer.connections());
  for server in &status.virtual_servers {
    let labels = [("virtual_server", server.name.as_str())];
    let help = "Requests, connections or sessions that are open.";
    page.add(
      "active_requests",
      "gauge",
      help,
      &labels,
      server.active as f64,
    );
  }
  let servers = || {
    status.pools.iter().flat_map(|pool| {
      let of_pool = |server| (pool.name.as_str(), server);
      pool.servers.iter().map(of_pool)
    })
  };
  let mut add = |name: &str, kind: &str, help: &str, value: &dyn Fn(&_) -> f64| {
    for (pool, server) in servers() {
      let server: &limentin_upstream::ServerStatus = server;
      let labels = [("pool", pool), ("server", server.address.as_str())];
      page.add(name, kind, help, &labels, value(server));
    }
  };
  add(
    "server_up",
    "gauge",
    "1 if the server gets requests.",
    &|server| {
      f64::from(u8::from(matches!(
        server.state,
        "up" | "unproven" | "drain"
      )))
    },
  );
  let help = "Requests that are open.";
  add("server_active_requests", "gauge", help, &|server| {
    server.active as f64
  });
  let help = "Requests that it got.";
  add("server_requests_total", "counter", help, &|server| {
    server.requests as f64
  });
  let help = "Requests without an answer.";
  add("server_failures_total", "counter", help, &|server| {
    server.failures as f64
  });
  let help = "Usual time until an answer begins.";
  add("server_seconds", "gauge", help, &|server| {
    server.latency_ms / 1000.0
  });
  for pool in &status.pools {
    let labels = [("pool", pool.name.as_str())];
    let help = "Requests that wait for a server.";
    page.add("pool_waiting", "gauge", help, &labels, pool.waiting as f64);
  }
  http3_to_backends(&mut page, &snapshot);
  sessions(&mut page, &snapshot);
  calls(&mut page, &status.webrtc);
  plugins(&mut page, &snapshot);
  caches(&mut page, &snapshot);
  access(&mut page, &snapshot, &status.sign_ins);
  filters(&mut page, &snapshot, &status.filters);
  for (name, refused) in snapshot.limiters.refused() {
    let labels = [("limiter", name.as_str())];
    let help = "Requests that it refused, or would have refused.";
    page.add(
      "limiter_refused_total",
      "counter",
      help,
      &labels,
      refused as f64,
    );
  }
  for tls in &status.tls {
    let address = tls.address.to_string();
    for (kind, count) in [
      ("yes", tls.post_quantum),
      ("no", tls.connections - tls.post_quantum),
    ] {
      let labels = [("address", address.as_str()), ("post_quantum", kind)];
      let help = "TLS connections of clients.";
      page.add(
        "tls_connections_total",
        "counter",
        help,
        &labels,
        count as f64,
      );
    }
  }
  for certificate in &status.certificates {
    let labels = [("certificate", certificate.name.as_str())];
    let help = "Days until the certificate ends.";
    page.add(
      "certificate_days",
      "gauge",
      help,
      &labels,
      certificate.days_left as f64,
    );
  }
  page.add(
    "udp_sessions_refused_total",
    "counter",
    "Datagrams of new clients that were dropped because of limits.udp_sessions.",
    &[],
    gateway.udp_places.refused() as f64,
  );
  let quic = &gateway.quic;
  for (name, kind, help, number) in [
    (
      "http3_connections_active",
      "gauge",
      "Connections that are open.",
      &quic.active,
    ),
    (
      "http3_connections_total",
      "counter",
      "Connections since the start.",
      &quic.connections,
    ),
    (
      "http3_connections_refused_total",
      "counter",
      "Clients that were turned away because of a limit.",
      &quic.refused,
    ),
    (
      "http3_addresses_checked_total",
      "counter",
      "Clients that had to show their address first.",
      &quic.checked,
    ),
    (
      "http3_early_requests_total",
      "counter",
      "Requests that came with the first packet.",
      &quic.early_requests,
    ),
    (
      "http3_moves_total",
      "counter",
      "Times that a client went on from another address.",
      &quic.moves,
    ),
    (
      "http3_packets_sent_total",
      "counter",
      "Packets to clients.",
      &quic.sent_packets,
    ),
    (
      "http3_packets_lost_total",
      "counter",
      "Packets to clients that didn't arrive.",
      &quic.lost_packets,
    ),
  ] {
    let number = number.load(Ordering::Relaxed) as f64;
    page.add(name, kind, help, &[], number);
  }
  let lost = snapshot.observer.logs.lost();
  page.add(
    "log_lines_lost_total",
    "counter",
    "Lines without room.",
    &[],
    lost as f64,
  );
  let lost = snapshot.observer.spans.lost();
  page.add(
    "spans_lost_total",
    "counter",
    "Spans without room.",
    &[],
    lost as f64,
  );
  page.into_text()
}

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
      quiet.log(&format!("traces: {error}"));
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
