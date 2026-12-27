//! All numbers as Prometheus reads them.

use std::sync::atomic::Ordering;

use limentin_observe::Page;
use limentin_plugin_host::Numbers;
use limentin_quic::PeerNumbers;

use crate::status::{FilterStatus, SignInStatus};
use crate::view::View;

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
fn http3_to_backends(page: &mut Page, view: &View<'_>) {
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
    for (pool, numbers) in &view.http3_pools {
      page.add(name, kind, help, &[("pool", pool)], value(numbers) as f64);
    }
  }
}

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
fn plugins(page: &mut Page, view: &View<'_>) {
  let configs = view.config.plugins.iter();
  let all = configs.filter_map(|config| view.plugins.get(&config.name));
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

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
fn sessions(page: &mut Page, view: &View<'_>) {
  let (totals, gauge, counter) = (view.sessions, "gauge", "counter");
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
fn caches(page: &mut Page, view: &View<'_>) {
  for cache in &view.caches {
    for (how, count) in &cache.requests {
      let labels = [("cache", cache.name.as_str()), ("result", *how)];
      let help = "Requests by where their answer came from.";
      page.add(
        "cache_requests_total",
        "counter",
        help,
        &labels,
        *count as f64,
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
    for cache in &view.caches {
      for (place, number) in ["memory", "disk"].into_iter().zip(value(&cache.size)) {
        let labels = [("cache", cache.name.as_str()), ("place", place)];
        page.add(name, "gauge", help, &labels, number);
      }
    }
  }
}

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
fn access(page: &mut Page, view: &View<'_>, sign_ins: &[SignInStatus]) {
  for (kind, name, counts) in view.access.counts() {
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
fn filters(page: &mut Page, view: &View<'_>, filters: &[FilterStatus]) {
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
  for bots in &view.config.bots {
    let Some(part) = view.waf.bots.get(&bots.name) else {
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
pub fn page(view: &View<'_>) -> String {
  let status = view.status();
  let mut page = Page::default();
  page.requests(&view.requests);
  page.connections(&view.connections);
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
  http3_to_backends(&mut page, view);
  sessions(&mut page, view);
  limentin_calls::tell(&mut page, &status.webrtc);
  limentin_tunnels::tell(&mut page, &status.forward_proxies);
  limentin_devices::tell(&mut page, &status.mqtt);
  crate::dns::tell(&mut page, &status.dns, &status.sites);
  limentin_models::tell(&mut page, view.models);
  plugins(&mut page, view);
  caches(&mut page, view);
  access(&mut page, view, &status.sign_ins);
  for (name, is_here) in &view.members {
    let labels = [("gateway", name.as_str())];
    let help = "Whether another gateway of the cluster is here.";
    page.add(
      "cluster_member_up",
      "gauge",
      help,
      &labels,
      f64::from(u8::from(*is_here)),
    );
  }
  filters(&mut page, view, &status.filters);
  for (name, refused) in view.limiters.refused() {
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
    view.udp_refused as f64,
  );
  let quic = view.http3;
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
  let lost = view.logs.lost();
  page.add(
    "log_lines_lost_total",
    "counter",
    "Lines without room.",
    &[],
    lost as f64,
  );
  let lost = view.spans.lost();
  page.add(
    "spans_lost_total",
    "counter",
    "Spans without room.",
    &[],
    lost as f64,
  );
  page.into_text()
}
