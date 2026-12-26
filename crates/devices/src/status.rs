//! How the devices are doing, for the config API and the metrics.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use limentin_observe::Page;
use serde::Serialize;

use crate::{Devices, Service};

#[derive(Debug, Serialize)]
pub struct MqttStatus {
  pub name: String,
  pub listen: Vec<SocketAddr>,
  pub enabled: bool,
  /// Devices that are connected now, and all that came.
  pub active: usize,
  pub connections: u64,
  pub groups: Vec<GroupStatus>,
  /// By reason: devices that couldn't come in, and why the others left.
  pub refused: BTreeMap<&'static str, u64>,
  pub ends: BTreeMap<&'static str, u64>,
}

#[derive(Debug, Serialize)]
pub struct GroupStatus {
  pub name: String,
  pub active: u64,
  pub connections: u64,
  /// Messages of devices, and for them.
  pub published: u64,
  pub delivered: u64,
  /// On topics that aren't theirs.
  pub refused_messages: u64,
  pub refused_filters: u64,
}

impl Devices {
  #[must_use]
  pub fn status(&self) -> Vec<MqttStatus> {
    self.all.iter().map(|service| service.status()).collect()
  }
}

impl Service {
  fn status(&self) -> MqttStatus {
    let kept = &self.kept;
    let (active, connections, _) = kept.counters.numbers();
    let copy = |counts: &Mutex<BTreeMap<_, _>>| {
      let counts = counts.lock().unwrap_or_else(PoisonError::into_inner);
      counts.clone()
    };
    let groups = kept.groups.lock().unwrap_or_else(PoisonError::into_inner);
    let mut groups: Vec<GroupStatus> = groups
      .iter()
      .map(|(name, numbers)| {
        let read = |number: &AtomicU64| number.load(Ordering::Relaxed);
        GroupStatus {
          name: name.to_string(),
          active: read(&numbers.active),
          connections: read(&numbers.connections),
          published: read(&numbers.published),
          delivered: read(&numbers.delivered),
          refused_messages: read(&numbers.refused_messages),
          refused_filters: read(&numbers.refused_filters),
        }
      })
      .collect();
    groups.sort_by(|a, b| a.name.cmp(&b.name));
    MqttStatus {
      name: self.config.name.to_string(),
      listen: self.config.listen.clone(),
      enabled: self.config.enabled,
      active,
      connections,
      groups,
      refused: copy(&kept.refusals),
      ends: copy(&kept.ends),
    }
  }
}

/// Adds the devices to the metrics. Their names aren't in them: there can be any number.
#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
pub fn tell(page: &mut Page, all: &[MqttStatus]) {
  type Value = fn(&GroupStatus) -> u64;
  let numbers: [(&str, &str, &str, Value); 6] = [
    ("active", "gauge", "Devices that are connected.", |one| {
      one.active
    }),
    (
      "connections_total",
      "counter",
      "Devices that came.",
      |one| one.connections,
    ),
    (
      "published_messages_total",
      "counter",
      "Messages of devices for their brokers.",
      |one| one.published,
    ),
    (
      "delivered_messages_total",
      "counter",
      "Messages of brokers for their devices.",
      |one| one.delivered,
    ),
    (
      "refused_messages_total",
      "counter",
      "Messages on topics that aren't for the device.",
      |one| one.refused_messages,
    ),
    (
      "refused_filters_total",
      "counter",
      "Topics that a device wanted to hear and may not.",
      |one| one.refused_filters,
    ),
  ];
  for (name, kind, help, value) in numbers {
    let name = format!("mqtt_{name}");
    for mqtt in all {
      for group in &mqtt.groups {
        let labels = [("mqtt", mqtt.name.as_str()), ("group", group.name.as_str())];
        page.add(&name, kind, help, &labels, value(group) as f64);
      }
    }
  }
  type Counts = fn(&MqttStatus) -> &BTreeMap<&'static str, u64>;
  let reasons: [(&str, &str, Counts); 2] = [
    (
      "mqtt_refused_connections_total",
      "Devices that couldn't come in.",
      |one| &one.refused,
    ),
    ("mqtt_ends_total", "Why devices left.", |one| &one.ends),
  ];
  for (name, help, counts) in reasons {
    for mqtt in all {
      for (reason, count) in counts(mqtt) {
        let labels = [("mqtt", mqtt.name.as_str()), ("reason", *reason)];
        page.add(name, "counter", help, &labels, *count as f64);
      }
    }
  }
}
