//! What the heads of media packets say, which stay readable when the media is encrypted (RTP,
//! RFC 3550, and SRTP, RFC 3711).

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Kinds that stand for reports about streams when both share a port (RFC 5761).
const REPORTS: std::ops::RangeInclusive<u8> = 192..=223;
/// Packets that are later than this are from a sender that started again.
const LARGEST_GAP: u16 = 3000;
/// A sender whose clock jumps by more than this many seconds has started again.
const LARGEST_JUMP: f64 = 5.0;
/// How long the bytes are counted that give the current speed.
const WINDOW: Duration = Duration::from_secs(1);
/// How many streams of a call are watched. A sender could invent any number of them.
const MOST_STREAMS: usize = 64;

/// The start of a media packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
  pub kind: u8,
  number: u16,
  time: u32,
  pub stream: u32,
}

impl Head {
  pub fn read(bytes: &[u8]) -> Option<Self> {
    let head = bytes.first_chunk::<12>()?;
    let [first, kind, n1, n0, t3, t2, t1, t0, s3, s2, s1, s0] = *head;
    if first >> 6 != 2 || REPORTS.contains(&kind) {
      return None;
    }
    Some(Self {
      kind: kind & 0x7f,
      number: u16::from_be_bytes([n1, n0]),
      time: u32::from_be_bytes([t3, t2, t1, t0]),
      stream: u32::from_be_bytes([s3, s2, s1, s0]),
    })
  }
}

/// How one stream arrives at the gateway.
#[derive(Debug)]
struct Stream {
  kind: u8,
  first: u64,
  /// The highest number so far, counted on when the 16 bits start again.
  highest: u64,
  /// Which of the last packets came, the highest in the lowest bit.
  seen: u64,
  packets: u64,
  bytes: u64,
  late: u64,
  copies: u64,
  /// Before the sender started again.
  lost_before: u64,
  jitter: f64,
  transit: Option<(Instant, u32)>,
  /// The bytes since then, and the speed before.
  window: (Instant, u64),
  bits_per_second: u64,
  started: Instant,
  last: Instant,
}

/// The numbers of one stream.
#[derive(Clone, Debug, PartialEq)]
pub struct StreamReport {
  pub stream: u32,
  /// The number that the description of the call gives a codec.
  pub kind: u8,
  pub packets: u64,
  pub bytes: u64,
  pub lost: u64,
  /// They came after a later one.
  pub late: u64,
  pub copies: u64,
  /// How unevenly packets arrive (RFC 3550, section 6.4.1). Unknown without the clock of the codec.
  pub jitter: Option<Duration>,
  /// In the last second or two.
  pub bits_per_second: u64,
  /// From the first to the last packet.
  pub time: Duration,
}

impl Stream {
  fn new(head: Head, now: Instant) -> Self {
    // Room below, so that a packet that was sent before the first one has a number too.
    let number = u64::from(head.number) + (1 << 16);
    Self {
      kind: head.kind,
      first: number,
      highest: number,
      seen: 0,
      packets: 0,
      bytes: 0,
      late: 0,
      copies: 0,
      lost_before: 0,
      jitter: 0.0,
      transit: None,
      window: (now, 0),
      bits_per_second: 0,
      started: now,
      last: now,
    }
  }

  fn lost(&self) -> u64 {
    let expected = self.highest - self.first + 1;
    self.lost_before + expected.saturating_sub(self.packets_since_start())
  }

  fn packets_since_start(&self) -> u64 {
    self.packets - self.copies
  }

  fn came(&mut self, head: Head, bytes: usize, clock: Option<u32>, now: Instant) {
    let ahead = head.number.wrapping_sub(low_bits(self.highest));
    let behind = low_bits(self.highest).wrapping_sub(head.number);
    if self.packets == 0 {
      self.seen = 1;
    } else if ahead == 0 {
      self.copies += 1;
    } else if ahead <= LARGEST_GAP {
      self.highest += u64::from(ahead);
      self.seen = self.seen.checked_shl(u32::from(ahead)).unwrap_or(0) | 1;
    } else if behind <= LARGEST_GAP {
      let bit = 1_u64.checked_shl(u32::from(behind)).unwrap_or(0);
      if self.seen & bit != 0 {
        self.copies += 1;
      } else {
        self.late += 1;
        self.seen |= bit;
        self.first = self.first.min(self.highest - u64::from(behind));
      }
    } else {
      // The numbers start somewhere else, so the count of what is missing does too.
      let lost = self.lost();
      let next = self.highest + u64::from(LARGEST_GAP);
      let number = next + u64::from(head.number.wrapping_sub(low_bits(next)));
      let packets = self.packets_since_start();
      self.lost_before = lost;
      self.first = number - packets;
      self.highest = number;
      self.seen = 1;
      self.transit = None;
    }
    self.packets += 1;
    self.bytes += bytes as u64;
    self.last = now;
    self.measure_speed(bytes as u64, now);
    if head.kind == self.kind {
      self.measure_jitter(head, clock, now);
    }
  }

  fn measure_speed(&mut self, bytes: u64, now: Instant) {
    let (start, before) = self.window;
    let time = now.duration_since(start);
    if time < WINDOW {
      self.window.1 += bytes;
      return;
    }
    let time = u64::try_from(time.as_millis()).unwrap_or(u64::MAX);
    self.bits_per_second = before.saturating_mul(8000) / time;
    self.window = (now, bytes);
  }

  fn measure_jitter(&mut self, head: Head, clock: Option<u32>, now: Instant) {
    let Some(clock) = clock else { return };
    if let Some((before, time)) = self.transit {
      let came = now.duration_since(before).as_secs_f64();
      let ticks = head.time.wrapping_sub(time).cast_signed();
      let difference = (came - f64::from(ticks) / f64::from(clock)).abs();
      if difference < LARGEST_JUMP {
        self.jitter += (difference - self.jitter) / 16.0;
      }
    }
    self.transit = Some((now, head.time));
  }

  fn report(&self, stream: u32, now: Instant) -> StreamReport {
    let is_silent = now.saturating_duration_since(self.last) > WINDOW * 2;
    let jitter = self.transit.map(|_| Duration::from_secs_f64(self.jitter));
    StreamReport {
      stream,
      kind: self.kind,
      packets: self.packets,
      bytes: self.bytes,
      lost: self.lost(),
      late: self.late,
      copies: self.copies,
      jitter,
      bits_per_second: if is_silent { 0 } else { self.bits_per_second },
      time: self.last.duration_since(self.started),
    }
  }
}

fn low_bits(number: u64) -> u16 {
  u16::try_from(number & 0xffff).unwrap_or_default()
}

/// The streams of one direction.
#[derive(Debug, Default)]
pub struct Streams(HashMap<u32, Stream>);

impl Streams {
  pub fn came(&mut self, bytes: &[u8], clocks: &HashMap<u8, u32>, now: Instant) {
    let Some(head) = Head::read(bytes) else {
      return;
    };
    if self.0.len() >= MOST_STREAMS && !self.0.contains_key(&head.stream) {
      return;
    }
    let stream = self.0.entry(head.stream);
    let stream = stream.or_insert_with(|| Stream::new(head, now));
    stream.came(head, bytes.len(), clocks.get(&head.kind).copied(), now);
  }

  pub fn report(&self) -> Vec<StreamReport> {
    let (now, streams) = (Instant::now(), self.0.iter());
    let mut all: Vec<_> = streams.map(|(id, one)| one.report(*id, now)).collect();
    all.sort_unstable_by_key(|one| one.stream);
    all
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn packet(number: u16, time: u32) -> Vec<u8> {
    let mut bytes = vec![0x80, 111];
    bytes.extend(number.to_be_bytes());
    bytes.extend(time.to_be_bytes());
    bytes.extend(7_u32.to_be_bytes());
    bytes.extend([0; 88]);
    bytes
  }

  fn after(numbers: impl IntoIterator<Item = u16>) -> StreamReport {
    let mut streams = Streams::default();
    let now = Instant::now();
    for number in numbers {
      streams.came(&packet(number, 0), &HashMap::new(), now);
    }
    streams.report().remove(0)
  }

  #[test]
  fn counts_what_is_lost_late_or_there_twice() {
    let counts = |one: StreamReport| (one.packets, one.lost, one.late, one.copies);
    assert_eq!(counts(after(1..=100)), (100, 0, 0, 0));
    assert_eq!(counts(after([1, 2, 5, 6])), (4, 2, 0, 0));
    assert_eq!(counts(after([1, 2, 4, 3, 5])), (5, 0, 1, 0));
    assert_eq!(counts(after([1, 2, 2, 3, 1])), (5, 0, 0, 2));
    assert_eq!(
      counts(after([5, 4, 6])),
      (3, 0, 1, 0),
      "the first one was late"
    );
    // The numbers start again after 65,535.
    assert_eq!(counts(after([65_534, 65_535, 1, 0, 2])), (5, 0, 1, 0));
    // Another start of the sender isn't a loss of thousands, and earlier losses stay.
    assert_eq!(counts(after([1, 3, 30_000, 30_001, 30_003])), (5, 2, 0, 0));
    assert_eq!(counts(after([1, 200])), (2, 198, 0, 0));
  }

  #[test]
  fn measures_how_evenly_packets_arrive() {
    let clocks = HashMap::from([(111, 48_000)]);
    let start = Instant::now();
    let jitter = |wait: fn(u32) -> u32| {
      let mut streams = Streams::default();
      for number in 0..200_u16 {
        let count = u32::from(number);
        let came = start + Duration::from_millis(u64::from(count * 20 + wait(count)));
        streams.came(&packet(number, count * 960), &clocks, came);
      }
      let report = streams.report().remove(0);
      report.jitter.expect("a clock").as_secs_f64() * 1000.0
    };
    assert!(jitter(|_| 0) < 0.01);
    // Every second packet is 10 ms late.
    let uneven = jitter(|count| count % 2 * 10);
    assert!((9.9..10.1).contains(&uneven), "{uneven}");
    let late = jitter(|count| count / 100 * 60_000);
    assert!(late < 0.01, "a sender may have a break: {late}");
  }

  #[test]
  fn knows_the_speed_of_the_last_second() {
    let start = Instant::now();
    let mut streams = Streams::default();
    for number in 0..=150_u16 {
      let came = start + Duration::from_millis(u64::from(number) * 20);
      streams.came(&packet(number, 0), &HashMap::new(), came);
    }
    // 50 packets of 100 bytes.
    assert_eq!(streams.report()[0].bits_per_second, 40_000);
  }

  #[test]
  fn only_media_has_streams() {
    assert!(Head::read(&packet(1, 1)).is_some());
    let mut report = packet(1, 1);
    report[1] = 200;
    assert_eq!(Head::read(&report), None);
    assert_eq!(Head::read(&packet(1, 1)[..11]), None);
    assert_eq!(Head::read(&[22; 50]), None, "a handshake");
  }

  #[test]
  fn an_inventive_sender_doesnt_fill_the_memory() {
    let mut streams = Streams::default();
    for stream in 0..1000_u32 {
      let mut bytes = packet(1, 1);
      bytes[8..12].copy_from_slice(&stream.to_be_bytes());
      streams.came(&bytes, &HashMap::new(), Instant::now());
    }
    assert_eq!(streams.report().len(), MOST_STREAMS);
  }
}
