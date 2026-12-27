use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use http::StatusCode;
use limentin_workers::Each;

/// In milliseconds.
const BUCKETS: [u32; 13] = [1, 3, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000];

/// The numbers of one virtual server since the start of the gateway.
#[derive(Default)]
pub struct Requests(Each<Numbers>);

#[derive(Default)]
struct Numbers {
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
    let numbers = self.0.mine();
    let add = |number: &AtomicU64, more: u64| number.fetch_add(more, Ordering::Relaxed);
    let class = usize::from(status.as_u16() / 100).saturating_sub(1);
    if let Some(number) = numbers.statuses.get(class) {
      add(number, 1);
    }
    let bucket = BUCKETS
      .iter()
      .position(|most| time <= Duration::from_millis(u64::from(*most)));
    if let Some(number) = bucket.and_then(|bucket| numbers.buckets.get(bucket)) {
      add(number, 1);
    }
    add(&numbers.all, 1);
    add(
      &numbers.microseconds,
      u64::try_from(time.as_micros()).unwrap_or(u64::MAX),
    );
    add(&numbers.bytes, bytes);
    if !finished {
      add(&numbers.unfinished, 1);
    }
  }

  /// Of all threads together.
  #[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
  fn read(&self, number: impl Fn(&Numbers) -> Option<&AtomicU64>) -> f64 {
    let all = self.0.all().filter_map(number);
    all.map(|one| one.load(Ordering::Relaxed)).sum::<u64>() as f64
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

/// How often a value was up to each of some bounds.
pub struct Histogram {
  bounds: &'static [f64],
  counts: Vec<AtomicU64>,
  all: AtomicU64,
  /// In millionths.
  sum: AtomicU64,
}

impl Histogram {
  /// `bounds` from the least to the most.
  #[must_use]
  pub fn new(bounds: &'static [f64]) -> Self {
    Self {
      bounds,
      counts: bounds.iter().map(|_| AtomicU64::new(0)).collect(),
      all: AtomicU64::new(0),
      sum: AtomicU64::new(0),
    }
  }

  #[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "what doesn't fit becomes the least or the most"
  )]
  pub fn add(&self, value: f64) {
    let place = self.bounds.iter().position(|bound| value <= *bound);
    if let Some(count) = place.and_then(|place| self.counts.get(place)) {
      count.fetch_add(1, Ordering::Relaxed);
    }
    self.all.fetch_add(1, Ordering::Relaxed);
    let millionths = (value * 1_000_000.0) as u64;
    self.sum.fetch_add(millionths, Ordering::Relaxed);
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

  /// All with the same name have to follow each other here too.
  #[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
  pub fn histogram(&mut self, name: &str, help: &str, labels: &[(&str, &str)], values: &Histogram) {
    self.about(name, "histogram", help);
    let read = |number: &AtomicU64| number.load(Ordering::Relaxed) as f64;
    let bucket = format!("{name}_bucket");
    let mut line = |bound: &str, value| {
      let labels: Vec<_> = labels.iter().copied().chain([("le", bound)]).collect();
      self.line(&bucket, &labels, value);
    };
    let mut sum = 0.0;
    for (bound, count) in values.bounds.iter().zip(&values.counts) {
      sum += read(count);
      line(&bound.to_string(), sum);
    }
    let all = read(&values.all);
    line("+Inf", all);
    self.line(&format!("{name}_sum"), labels, read(&values.sum) / 1e6);
    self.line(&format!("{name}_count"), labels, all);
  }

  /// The numbers of all virtual servers.
  pub fn requests(&mut self, servers: &[(&str, &Requests)]) {
    for (name, numbers) in servers {
      for class in 1..=5 {
        let labels = [("virtual_server", *name), ("status", &format!("{class}xx"))];
        self.add(
          "answers_total",
          "counter",
          "Answers by status.",
          &labels,
          numbers.read(|one| one.statuses.get(class - 1)),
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
        numbers.read(|one| Some(&one.bytes)),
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
        numbers.read(|one| Some(&one.unfinished)),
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
      for (place, most) in BUCKETS.iter().enumerate() {
        sum += numbers.read(|one| one.buckets.get(place));
        let most = (f64::from(*most) / 1000.0).to_string();
        let labels = [("virtual_server", *name), ("le", &most)];
        self.line("request_seconds_bucket", &labels, sum);
      }
      let all = numbers.read(|one| Some(&one.all));
      let labels = [("virtual_server", *name), ("le", "+Inf")];
      self.line("request_seconds_bucket", &labels, all);
      let labels = [("virtual_server", *name)];
      let time = numbers.read(|one| Some(&one.microseconds)) / 1_000_000.0;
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

  #[test]
  fn a_histogram_counts_up_to_each_bound() {
    let times = Histogram::new(&[0.5, 1.0]);
    for time in [0.25, 0.5, 0.75, 9.0] {
      times.add(time);
    }
    let mut page = Page::default();
    page.histogram("word_seconds", "Time.", &[("ai", "a")], &times);
    let expected = "# HELP limentin_word_seconds Time.\n\
      # TYPE limentin_word_seconds histogram\n\
      limentin_word_seconds_bucket{ai=\"a\",le=\"0.5\"} 2\n\
      limentin_word_seconds_bucket{ai=\"a\",le=\"1\"} 3\n\
      limentin_word_seconds_bucket{ai=\"a\",le=\"+Inf\"} 4\n\
      limentin_word_seconds_sum{ai=\"a\"} 10.5\n\
      limentin_word_seconds_count{ai=\"a\"} 4\n";
    assert_eq!(page.into_text(), expected);
  }
}
