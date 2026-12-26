//! The numbers of all calls, for the metrics.

use limentin_observe::Page;

use crate::{CallStatus, StreamStatus, Sum, WebRtcStatus};

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
pub fn tell(page: &mut Page, all: &[WebRtcStatus]) {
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

fn mean(numbers: impl Iterator<Item = f64>) -> f64 {
  let (sum, count) = numbers.fold((0.0, 0.0), |(sum, count), one| (sum + one, count + 1.0));
  if count > 0.0 { sum / count } else { 0.0 }
}
