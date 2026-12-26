//! How the forward proxies are doing, for the config API and the metrics.

use std::net::SocketAddr;

use limentin_forward::{DestinationNumbers, Flow};
use limentin_observe::Page;
use serde::Serialize;

use crate::ForwardProxies;

/// The flows with the most bytes that the status shows.
const MOST_FLOWS: usize = 20;

#[derive(Debug, Serialize)]
pub struct ForwardProxyStatus {
  pub name: String,
  pub listen: Vec<SocketAddr>,
  pub enabled: bool,
  /// Open now, and since the start.
  pub active: usize,
  pub connections: u64,
  /// The clients and destinations with the most bytes.
  pub flows: Vec<Flow>,
  /// Each entry of `to` that was used.
  pub destinations: Vec<DestinationNumbers>,
  /// By reason.
  pub refused: Vec<(&'static str, u64)>,
}

impl ForwardProxies {
  #[must_use]
  pub fn status(&self) -> Vec<ForwardProxyStatus> {
    let of = |proxy: &std::sync::Arc<crate::Proxy>| {
      let (active, connections, _) = proxy.kept.counters.numbers();
      let traffic = &proxy.kept.traffic;
      ForwardProxyStatus {
        name: proxy.config.name.to_string(),
        listen: proxy.config.listen.clone(),
        enabled: proxy.config.enabled,
        active,
        connections,
        flows: traffic.flows(MOST_FLOWS),
        destinations: traffic.destinations(),
        refused: traffic.refusals(),
      }
    };
    self.all.iter().map(of).collect()
  }
}

/// Adds the forward proxies to the metrics. Clients aren't in them: there can be any number.
#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
pub fn tell(page: &mut Page, all: &[ForwardProxyStatus]) {
  for one in all {
    let labels = [("forward_proxy", one.name.as_str())];
    let (name, help) = ("forward_proxy_active", "Connections that are open.");
    page.add(name, "gauge", help, &labels, one.active as f64);
  }
  type Value = fn(&DestinationNumbers) -> u64;
  let numbers: [(&str, &str, Value); 3] = [
    (
      "connections_total",
      "Connections that got through.",
      |one| one.connections,
    ),
    ("received_bytes_total", "Bytes of clients.", |one| {
      one.received
    }),
    ("sent_bytes_total", "Bytes for clients.", |one| one.sent),
  ];
  for (name, help, value) in numbers {
    for proxy in all {
      for one in &proxy.destinations {
        let labels = [
          ("forward_proxy", proxy.name.as_str()),
          ("listed_as", one.listed_as.as_str()),
        ];
        let name = format!("forward_proxy_{name}");
        page.add(&name, "counter", help, &labels, value(one) as f64);
      }
    }
  }
  for proxy in all {
    for (reason, count) in &proxy.refused {
      let labels = [("forward_proxy", proxy.name.as_str()), ("reason", *reason)];
      let (name, help) = ("forward_proxy_refused_total", "Those that didn't.");
      page.add(name, "counter", help, &labels, *count as f64);
    }
  }
}
