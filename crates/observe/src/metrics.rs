use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use http::StatusCode;

/// In milliseconds.
const BUCKETS: [u32; 13] = [1, 3, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000];

/// The numbers of one virtual server since the start of the gateway.
#[derive(Default)]
pub struct Requests {
  /// 1xx to 5xx.
  statuses: [AtomicU64; 5],
  buckets: [AtomicU64; BUCKETS.len()],
  all: AtomicU64,
  microseconds: AtomicU64,
  bytes: AtomicU64,
  /// Answers that broke off, mostly because the client left.
  unfinished: AtomicU64,
}

impl Requests {
  pub fn add(&self, status: StatusCode, time: Duration, bytes: u64, finished: bool) {
    let add = |number: &AtomicU64, more: u64| number.fetch_add(more, Ordering::Relaxed);
    let class = usize::from(status.as_u16() / 100).saturating_sub(1);
    if let Some(number) = self.statuses.get(class) {
      add(number, 1);
    }
    let bucket = BUCKETS
      .iter()
      .position(|most| time <= Duration::from_millis(u64::from(*most)));
    if let Some(number) = bucket.and_then(|bucket| self.buckets.get(bucket)) {
      add(number, 1);
    }
    add(&self.all, 1);
    add(
      &self.microseconds,
      u64::try_from(time.as_micros()).unwrap_or(u64::MAX),
    );
    add(&self.bytes, bytes);
    add(&self.unfinished, u64::from(!finished));
  }
}

/// The numbers of one stream since the start of the gateway.
#[derive(Default)]
pub struct Connections {
  /// 1xx to 5xx, for those that are over.
  statuses: [AtomicU64; 5],
  microseconds: AtomicU64,
  received: AtomicU64,
  sent: AtomicU64,
}

impl Connections {
  /// One that is over, with the bytes that its client sent and got.
  pub fn add(&self, status: StatusCode, time: Duration, received: u64, sent: u64) {
    let add = |number: &AtomicU64, more: u64| number.fetch_add(more, Ordering::Relaxed);
    let class = usize::from(status.as_u16() / 100).saturating_sub(1);
    if let Some(number) = self.statuses.get(class) {
      add(number, 1);
    }
    let time = u64::try_from(time.as_micros()).unwrap_or(u64::MAX);
    add(&self.microseconds, time);
    add(&self.received, received);
    add(&self.sent, sent);
  }
}

/// A page in the text format of Prometheus.
#[derive(Default)]
pub struct Page {
  text: String,
  last: String,
}

impl Page {
  /// One number. All numbers with the same name have to follow each other.
  pub fn add(&mut self, name: &str, kind: &str, help: &str, labels: &[(&str, &str)], value: f64) {
    self.about(name, kind, help);
    self.line(name, labels, value);
  }

  fn about(&mut self, name: &str, kind: &str, help: &str) {
    if self.last != name {
      name.clone_into(&mut self.last);
      let _ = writeln!(
        self.text,
        "# HELP limentin_{name} {help}\n# TYPE limentin_{name} {kind}"
      );
    }
  }

  fn line(&mut self, name: &str, labels: &[(&str, &str)], value: f64) {
    let _ = write!(self.text, "limentin_{name}");
    for (place, (label, value)) in labels.iter().enumerate() {
      let start = if place == 0 { '{' } else { ',' };
      let value = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
      let _ = write!(self.text, "{start}{label}=\"{value}\"");
    }
    let end = if labels.is_empty() { "" } else { "}" };
    let _ = writeln!(self.text, "{end} {value}");
  }

  /// The numbers of all virtual servers.
  #[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
  pub fn requests(&mut self, servers: &[(&str, &Requests)]) {
    let read = |number: &AtomicU64| number.load(Ordering::Relaxed) as f64;
    for (name, numbers) in servers {
      for (class, number) in (1..).zip(&numbers.statuses) {
        let labels = [("virtual_server", *name), ("status", &format!("{class}xx"))];
        self.add(
          "answers_total",
          "counter",
          "Answers by status.",
          &labels,
          read(number),
        );
      }
    }
    for (name, numbers) in servers {
      let labels = [("virtual_server", *name)];
      let help = "Bytes of the bodies of answers.";
      self.add(
        "answer_bytes_total",
        "counter",
        help,
        &labels,
        read(&numbers.bytes),
      );
    }
    for (name, numbers) in servers {
      let labels = [("virtual_server", *name)];
      let help = "Answers that broke off, mostly because the client left.";
      self.add(
        "unfinished_total",
        "counter",
        help,
        &labels,
        read(&numbers.unfinished),
      );
    }
    let seconds = "request_seconds";
    for (name, numbers) in servers {
      self.about(
        seconds,
        "histogram",
        "Time until the client had its whole answer.",
      );
      let mut sum = 0.0;
      for (most, number) in BUCKETS.iter().zip(&numbers.buckets) {
        sum += read(number);
        let most = (f64::from(*most) / 1000.0).to_string();
        let labels = [("virtual_server", *name), ("le", &most)];
        self.line("request_seconds_bucket", &labels, sum);
      }
      let all = read(&numbers.all);
      let labels = [("virtual_server", *name), ("le", "+Inf")];
      self.line("request_seconds_bucket", &labels, all);
      let labels = [("virtual_server", *name)];
      let time = read(&numbers.microseconds) / 1_000_000.0;
      self.line("request_seconds_sum", &labels, time);
      self.line("request_seconds_count", &labels, all);
    }
  }

  /// The numbers of all streams.
  #[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
  pub fn connections(&mut self, streams: &[(&str, &Connections)]) {
    let read = |number: &AtomicU64| number.load(Ordering::Relaxed) as f64;
    let help = "Connections and UDP sessions that are over, by status.";
    for (name, numbers) in streams {
      for (class, number) in (1..).zip(&numbers.statuses) {
        let labels = [("stream", *name), ("status", &format!("{class}xx"))];
        self.add("stream_ends_total", "counter", help, &labels, read(number));
      }
    }
    type Read = fn(&Connections) -> f64;
    let all: [(&str, &str, Read); 3] = [
      (
        "stream_seconds_total",
        "How long they were open, all together.",
        |one| one.microseconds.load(Ordering::Relaxed) as f64 / 1_000_000.0,
      ),
      (
        "stream_received_bytes_total",
        "Bytes that clients sent.",
        |one| one.received.load(Ordering::Relaxed) as f64,
      ),
      (
        "stream_sent_bytes_total",
        "Bytes that clients got.",
        |one| one.sent.load(Ordering::Relaxed) as f64,
      ),
    ];
    for (metric, help, value) in all {
      for (name, numbers) in streams {
        let labels = [("stream", *name)];
        self.add(metric, "counter", help, &labels, value(numbers));
      }
    }
  }

  #[must_use]
  pub fn into_text(self) -> String {
    self.text
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn counts_streams_apart_from_requests() {
    let numbers = Connections::default();
    numbers.add(StatusCode::OK, Duration::from_millis(1500), 10, 2000);
    numbers.add(StatusCode::BAD_GATEWAY, Duration::ZERO, 5, 0);
    let mut page = Page::default();
    page.connections(&[("db", &numbers)]);
    let text = page.into_text();
    for line in [
      "limentin_stream_ends_total{stream=\"db\",status=\"2xx\"} 1\n",
      "limentin_stream_ends_total{stream=\"db\",status=\"5xx\"} 1\n",
      "limentin_stream_seconds_total{stream=\"db\"} 1.5\n",
      "limentin_stream_received_bytes_total{stream=\"db\"} 15\n",
      "limentin_stream_sent_bytes_total{stream=\"db\"} 2000\n",
    ] {
      assert!(text.contains(line), "{line}\n{text}");
    }
  }

  #[test]
  fn writes_what_prometheus_reads() {
    let numbers = Requests::default();
    numbers.add(StatusCode::OK, Duration::from_millis(2), 100, true);
    numbers.add(StatusCode::NOT_FOUND, Duration::from_secs(60), 5, false);
    let mut page = Page::default();
    page.add("up", "gauge", "One.", &[], 1.0);
    page.add("x", "gauge", "Two.", &[("a", "b\"c")], 0.5);
    page.requests(&[("web", &numbers)]);
    let text = page.into_text();
    for line in [
      "# HELP limentin_up One.\n# TYPE limentin_up gauge\nlimentin_up 1\n",
      "limentin_x{a=\"b\\\"c\"} 0.5\n",
      "limentin_answers_total{virtual_server=\"web\",status=\"2xx\"} 1\n",
      "limentin_answers_total{virtual_server=\"web\",status=\"4xx\"} 1\n",
      "limentin_answer_bytes_total{virtual_server=\"web\"} 105\n",
      "limentin_unfinished_total{virtual_server=\"web\"} 1\n",
      "# TYPE limentin_request_seconds histogram\n",
      "limentin_request_seconds_bucket{virtual_server=\"web\",le=\"0.001\"} 0\n",
      "limentin_request_seconds_bucket{virtual_server=\"web\",le=\"0.003\"} 1\n",
      "limentin_request_seconds_bucket{virtual_server=\"web\",le=\"10\"} 1\n",
      "limentin_request_seconds_bucket{virtual_server=\"web\",le=\"+Inf\"} 2\n",
      "limentin_request_seconds_sum{virtual_server=\"web\"} 60.002\n",
      "limentin_request_seconds_count{virtual_server=\"web\"} 2\n",
    ] {
      assert!(text.contains(line), "{line}\n{text}");
    }
    assert_eq!(text.matches("# TYPE limentin_answers_total").count(), 1);
  }
}
