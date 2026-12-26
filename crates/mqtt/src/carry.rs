//! The packets of one device on their way to its broker and back.

use std::future::poll_fn;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split};
use tokio::sync::Mutex as Turn;
use tokio::time::{Instant, sleep, timeout};

use crate::answers::{GOING_AWAY, NOT_ALLOWED, SILENT, disconnect};
use crate::guard::{Asked, Fate, Guard};
use crate::packets::{
  Bad, CONNACK, DISCONNECT, Head, PUBLISH, PUBREL, Packets, STALLED, SUBACK, SUBSCRIBE, Trouble,
};
use crate::publish::{Publish, front};
use crate::{Connect, Rights, Version};

/// Of a packet that isn't a message.
const LARGEST_OTHER: usize = 64 * 1024;
/// Of the topic and the properties of a message.
const LARGEST_FRONT: usize = 128 * 1024;
/// Of a payload that goes on at once.
const PIECE: usize = 16 * 1024;
/// For the last words.
const GOODBYE: Duration = Duration::from_secs(5);

/// What a device may do besides its rights.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
  /// Of a whole packet, in bytes.
  pub largest: usize,
  /// Faster devices have to wait.
  pub messages_per_second: Option<u32>,
  /// For a device that doesn't promise to say something in time.
  pub silence: Duration,
  /// Whether a message on a foreign topic ends the connection. Otherwise it goes nowhere.
  pub strict: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Event<'a> {
  Published,
  Delivered,
  /// The topic. Empty: the one of an alias.
  RefusedMessage(&'a str),
  RefusedFilter,
}

/// Why it is over.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum End {
  /// The device said goodbye.
  Done,
  /// It left without a word, or can't be reached.
  Gone,
  /// It didn't keep its promise to say something in time.
  Silent,
  Broker,
  /// We wanted it to go.
  Left,
  /// It did something wrong.
  Bad(Bad),
}

#[derive(Debug)]
pub struct Carried {
  /// Bytes for the broker, and for the device.
  pub received: u64,
  pub sent: u64,
  pub end: End,
}

/// A broker that has heard the first message of a device, and has answered.
pub struct Broker<B> {
  packets: Packets<ReadHalf<B>>,
  to: WriteHalf<B>,
}

impl<B: AsyncRead + AsyncWrite> Broker<B> {
  /// Introduces a device.
  ///
  /// # Errors
  /// When the broker isn't one, or says that it can't take anybody now.
  pub async fn meet(broker: B, connect: &Connect) -> Result<Self, String> {
    let (from, mut to) = split(broker);
    let say = async {
      to.write_all(&connect.write()).await?;
      to.flush().await
    };
    let said = say.await;
    said.map_err(|error| format!("it doesn't listen: {error}"))?;
    let mut packets = Packets::new(from, BytesMut::new());
    let answered = async {
      let head = packets.head().await?;
      if head.length > LARGEST_OTHER {
        return Err(Bad::TOO_LARGE.into());
      }
      packets.wait_for(head.whole()).await?;
      Ok(head)
    };
    let head = answered.await.map_err(|trouble| match trouble {
      Trouble::Bad(bad) => bad.to_string(),
      Trouble::Gone => "it hangs up".to_owned(),
    })?;
    let answer = packets.seen().get(head.size + 1);
    let is_unable = match connect.version {
      Version::V3 => answer == Some(&3),
      Version::V5 => matches!(answer, Some(0x88 | 0x89)),
    };
    match head.kind {
      CONNACK if is_unable => Err("it takes nobody now".to_owned()),
      // The second kind asks the device for more before the answer.
      CONNACK | 15 => Ok(Self { packets, to }),
      _ => Err("it doesn't speak MQTT".to_owned()),
    }
  }
}

pub struct Between<C, B> {
  pub client: C,
  /// What came after its first message.
  pub rest: BytesMut,
  pub broker: Broker<B>,
}

struct Way<'a, C, B, P, H> {
  version: Version,
  limits: Limits,
  guard: Mutex<Guard>,
  /// Whole packets take turns.
  to_client: Turn<WriteHalf<C>>,
  to_broker: Turn<WriteHalf<B>>,
  /// How long the device may be silent, in milliseconds.
  silence: AtomicU64,
  received: AtomicU64,
  sent: AtomicU64,
  pace: &'a P,
  hear: &'a H,
}

/// Carries packets until one side leaves or `leave` is ready. `pace` says how long to wait after
/// so many bytes, and `hear` gets to know what happens.
pub async fn carry<C, B, P, H>(
  between: Between<C, B>,
  connect: &Connect,
  rights: Rights,
  limits: Limits,
  pace: P,
  hear: H,
  leave: impl Future<Output = ()>,
) -> Carried
where
  C: AsyncRead + AsyncWrite,
  B: AsyncRead + AsyncWrite,
  P: Fn(usize) -> Duration,
  H: Fn(Event<'_>),
{
  let (from_client, to_client) = split(between.client);
  let way = Way {
    version: connect.version,
    limits,
    guard: Mutex::new(Guard::new(connect.version, rights)),
    to_client: Turn::new(to_client),
    to_broker: Turn::new(between.broker.to),
    silence: AtomicU64::new(silence(connect.keep_alive, limits.silence)),
    received: AtomicU64::new(0),
    sent: AtomicU64::new(0),
    pace: &pace,
    hear: &hear,
  };
  let from_client = Packets::new(from_client, between.rest);
  let end = {
    let mut down = std::pin::pin!(way.down(between.broker.packets));
    // The answer of the broker is here already. It takes its turn before a goodbye can, because a
    // device may send something wrong before it has read that answer.
    match poll_fn(|context| Poll::Ready(down.as_mut().poll(context))).await {
      Poll::Ready(end) => end,
      Poll::Pending => tokio::select! {
        end = way.up(from_client, leave) => end,
        end = down => end,
      },
    }
  };
  let goodbye = async {
    let _ = way.to_client.lock().await.shutdown().await;
    let _ = way.to_broker.lock().await.shutdown().await;
  };
  let _ = timeout(GOODBYE, goodbye).await;
  Carried {
    received: way.received.into_inner(),
    sent: way.sent.into_inner(),
    end,
  }
}

/// One and a half times what was promised (section 3.1.2.10).
fn silence(keep_alive: u16, without: Duration) -> u64 {
  if keep_alive == 0 {
    u64::try_from(without.as_millis()).unwrap_or(u64::MAX)
  } else {
    u64::from(keep_alive) * 1500
  }
}

/// How long the next message has to wait, so that no more than `rate` go through in a second. As
/// many may come at once.
fn wait(free_at: &mut Option<Instant>, rate: Option<u32>, now: Instant) -> Duration {
  const SECOND: Duration = Duration::from_secs(1);
  let Some(rate) = rate else {
    return Duration::ZERO;
  };
  let ahead = free_at.map_or(now, |free_at| free_at.max(now)) + SECOND / rate.max(1);
  *free_at = Some(ahead);
  (ahead - now).saturating_sub(SECOND)
}

impl<C, B, P, H> Way<'_, C, B, P, H>
where
  C: AsyncRead + AsyncWrite,
  B: AsyncRead + AsyncWrite,
  P: Fn(usize) -> Duration,
  H: Fn(Event<'_>),
{
  fn guard(&self) -> MutexGuard<'_, Guard> {
    self.guard.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// From the device to the broker.
  async fn up(&self, mut packets: Packets<ReadHalf<C>>, leave: impl Future<Output = ()>) -> End {
    let mut leave = std::pin::pin!(leave);
    let mut free_at = None;
    loop {
      let silence = Duration::from_millis(self.silence.load(Ordering::Relaxed));
      let head = tokio::select! {
        biased;
        () = leave.as_mut() => {
          // For the broker, the device leaves by itself, so nobody gets its last will.
          let _ = self.tell_broker(&disconnect(self.version, 0), true).await;
          self.goodbye(GOING_AWAY).await;
          return End::Left;
        }
        head = timeout(silence, packets.head()) => head,
      };
      let passed = match head {
        Err(_) => {
          self.goodbye(SILENT).await;
          return End::Silent;
        }
        Ok(Err(trouble)) => Err(trouble.into()),
        Ok(Ok(head)) => self.pass_up(&mut packets, head, &mut free_at).await,
      };
      if let Err(end) = passed {
        if let End::Bad(bad) = end {
          self.goodbye(bad.code).await;
        }
        return end;
      }
    }
  }

  async fn pass_up(
    &self,
    packets: &mut Packets<ReadHalf<C>>,
    head: Head,
    free_at: &mut Option<Instant>,
  ) -> Result<(), End> {
    let is_new = self.version == Version::V5;
    match head.kind {
      PUBLISH => {
        self.publish(packets, head).await?;
        sleep(wait(
          free_at,
          self.limits.messages_per_second,
          Instant::now(),
        ))
        .await;
      }
      4..=8 | 10 | 12 | DISCONNECT => {
        let whole = take_whole(packets, head).await?;
        let body = whole.get(head.size..).unwrap_or_default();
        let answer = match head.kind {
          PUBREL => self.guard().release(body),
          SUBSCRIBE => {
            let refused = || (self.hear)(Event::RefusedFilter);
            let asked = self.guard().subscribe(body, refused);
            match asked.map_err(End::Bad)? {
              Asked::Pass => None,
              Asked::Changed(changed) => return self.tell_broker(&changed, true).await,
              Asked::Answered(answer) => Some(answer),
            }
          }
          _ => None,
        };
        if let Some(answer) = answer {
          return self.tell_client(&answer).await;
        }
        self.tell_broker(&whole, packets.seen().is_empty()).await?;
        if head.kind == DISCONNECT {
          self.flush_broker().await?;
          return Err(End::Done);
        }
      }
      15 if is_new => {
        let whole = take_whole(packets, head).await?;
        self.tell_broker(&whole, true).await?;
      }
      1 => return Err(End::Bad(Bad::protocol("a second CONNECT"))),
      _ => {
        let bad = Bad::protocol("a packet that only brokers send");
        return Err(End::Bad(bad));
      }
    }
    Ok(())
  }

  async fn publish(&self, packets: &mut Packets<ReadHalf<C>>, head: Head) -> Result<(), End> {
    if head.whole() > self.limits.largest {
      return Err(End::Bad(Bad::TOO_LARGE));
    }
    let size = loop {
      let seen = packets.seen().get(head.size..).unwrap_or_default();
      let seen = seen.get(..head.length).unwrap_or(seen);
      match front(head.flags, seen, self.version).map_err(End::Bad)? {
        Some(size) if size <= head.length.min(LARGEST_FRONT) => break size,
        None if seen.len() < head.length => packets.wait_for_more().await?,
        _ => {
          let bad = Bad::malformed("a message is shorter than it says");
          return Err(End::Bad(bad));
        }
      }
    };
    let start = packets.take(head.size + size).await?;
    let bytes = start.get(head.size..).unwrap_or_default();
    let message = Publish::read(head.flags, bytes, self.version).map_err(End::Bad)?;
    let fate = self.guard().publish(&message).map_err(End::Bad)?;
    let mut left = head.length - size;
    match fate {
      Fate::Pass => {
        self
          .tell_broker(&start, left == 0 && packets.seen().is_empty())
          .await?;
        while left > 0 {
          let piece = packets.take_some(left.min(PIECE)).await?;
          left -= piece.len();
          let flush = packets.seen().is_empty();
          self.tell_broker(&piece, flush).await?;
        }
        (self.hear)(Event::Published);
      }
      Fate::Drop(answer) => {
        (self.hear)(Event::RefusedMessage(message.topic));
        if self.limits.strict {
          return Err(End::Bad(Bad::NOT_ALLOWED));
        }
        while left > 0 {
          left -= packets.take_some(left).await?.len();
        }
        if let Some(answer) = answer {
          self.tell_client(&answer).await?;
        }
      }
    }
    Ok(())
  }

  async fn tell_broker(&self, bytes: &[u8], flush: bool) -> Result<(), End> {
    let mut to = self.to_broker.lock().await;
    let say = async {
      to.write_all(bytes).await?;
      if flush { to.flush().await } else { Ok(()) }
    };
    if !matches!(timeout(STALLED, say).await, Ok(Ok(()))) {
      return Err(End::Broker);
    }
    drop(to);
    add(&self.received, bytes);
    sleep((self.pace)(bytes.len())).await;
    Ok(())
  }

  async fn flush_broker(&self) -> Result<(), End> {
    let mut to = self.to_broker.lock().await;
    match timeout(STALLED, to.flush()).await {
      Ok(Ok(())) => Ok(()),
      _ => Err(End::Broker),
    }
  }

  /// One whole packet of our own.
  async fn tell_client(&self, bytes: &[u8]) -> Result<(), End> {
    let mut to = self.to_client.lock().await;
    self.write(&mut to, bytes, true).await
  }

  async fn write(&self, to: &mut WriteHalf<C>, bytes: &[u8], flush: bool) -> Result<(), End> {
    let say = async {
      to.write_all(bytes).await?;
      if flush { to.flush().await } else { Ok(()) }
    };
    if !matches!(timeout(STALLED, say).await, Ok(Ok(()))) {
      return Err(End::Gone);
    }
    add(&self.sent, bytes);
    Ok(())
  }

  /// Only MQTT 5.0 has words for it.
  async fn goodbye(&self, code: u8) {
    if self.version == Version::V5 {
      let bytes = disconnect(self.version, code);
      let _ = timeout(GOODBYE, self.tell_client(&bytes)).await;
    }
  }

  /// From the broker to the device.
  async fn down(&self, mut packets: Packets<ReadHalf<B>>) -> End {
    loop {
      let passed = match packets.head().await {
        Ok(head) => self.pass_down(&mut packets, head).await,
        Err(_) => Err(End::Broker),
      };
      match passed {
        Ok(()) => {}
        Err(End::Broker) => {
          self.goodbye(GOING_AWAY).await;
          return End::Broker;
        }
        Err(end) => return end,
      }
    }
  }

  async fn pass_down(&self, packets: &mut Packets<ReadHalf<B>>, head: Head) -> Result<(), End> {
    let broken = |_: Trouble| End::Broker;
    if head.kind == PUBLISH {
      let mut left = head.whole();
      let mut to = self.to_client.lock().await;
      while left > 0 {
        let piece = packets.take_some(left.min(PIECE)).await.map_err(broken)?;
        left -= piece.len();
        let flush = packets.seen().is_empty();
        self.write(&mut to, &piece, flush).await?;
        let wait = (self.pace)(piece.len());
        sleep(wait).await;
      }
      drop(to);
      (self.hear)(Event::Delivered);
      return Ok(());
    }
    if head.length > LARGEST_OTHER {
      return Err(End::Broker);
    }
    let whole = packets.take(head.whole()).await.map_err(broken)?;
    let body = whole.get(head.size..).unwrap_or_default();
    let broken = |_: Bad| End::Broker;
    let changed = match head.kind {
      CONNACK => {
        let largest = u32::try_from(self.limits.largest).unwrap_or(u32::MAX);
        let welcome = self.guard().welcome(body, largest).map_err(broken)?;
        if let Some(keep_alive) = welcome.keep_alive {
          let milliseconds = silence(keep_alive, self.limits.silence);
          self.silence.store(milliseconds, Ordering::Relaxed);
        }
        welcome.changed
      }
      SUBACK => self.guard().answer_to_subscribe(body).map_err(broken)?,
      4..=7 | 11 | 13..=15 => None,
      _ => return Err(End::Broker),
    };
    self.tell_client(&changed.unwrap_or(whole)).await
  }
}

impl From<Trouble> for End {
  /// Of the device. What a broker does wrong is never called bad.
  fn from(trouble: Trouble) -> Self {
    match trouble {
      Trouble::Bad(bad) => Self::Bad(bad),
      Trouble::Gone => Self::Gone,
    }
  }
}

fn add(count: &AtomicU64, bytes: &[u8]) {
  let bytes = u64::try_from(bytes.len()).unwrap_or(0);
  count.fetch_add(bytes, Ordering::Relaxed);
}

async fn take_whole<R>(packets: &mut Packets<R>, head: Head) -> Result<Bytes, End>
where
  R: AsyncRead + Unpin,
{
  if head.length > LARGEST_OTHER {
    return Err(End::Bad(Bad::TOO_LARGE));
  }
  Ok(packets.take(head.whole()).await?)
}

impl End {
  /// For logs and metrics.
  #[must_use]
  pub fn name(self) -> &'static str {
    match self {
      Self::Done => "done",
      Self::Gone => "gone",
      Self::Silent => "silent",
      Self::Broker => "broker",
      Self::Left => "sent away",
      Self::Bad(Bad {
        code: NOT_ALLOWED, ..
      }) => "not allowed",
      Self::Bad(Bad::TOO_LARGE) => "too large",
      Self::Bad(_) => "malformed",
    }
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use tokio::io::{AsyncReadExt, DuplexStream, duplex};
  use tokio::sync::oneshot;
  use tokio::task::JoinHandle;

  use super::*;
  use crate::Filter;

  struct Talk {
    device: DuplexStream,
    broker: DuplexStream,
    leave: oneshot::Sender<()>,
    carried: JoinHandle<Carried>,
    heard: Arc<Mutex<Vec<String>>>,
  }

  const LIMITS: Limits = Limits {
    largest: 100,
    messages_per_second: None,
    silence: Duration::from_secs(600),
    strict: false,
  };

  fn connect(version: u8) -> Connect {
    let mut body = vec![0, 4];
    body.extend(b"MQTT");
    body.extend([version, 2, 0, 10]);
    if version == 5 {
      body.push(0);
    }
    body.extend([0, 1, b'a']);
    Connect::read(&body).expect("a good first message")
  }

  async fn exactly(from: &mut DuplexStream, wanted: &[u8]) {
    let mut bytes = vec![0; wanted.len()];
    from.read_exact(&mut bytes).await.expect("as many bytes");
    assert_eq!(bytes, wanted);
  }

  /// A device whose broker has said yes.
  async fn start(version: u8, limits: Limits, yes: &'static [u8]) -> Talk {
    let connect = connect(version);
    let (mut device, client) = duplex(4096);
    let (mut broker, server) = duplex(4096);
    broker.write_all(yes).await.expect("it is open");
    let server = Broker::meet(server, &connect).await.expect("a broker");
    exactly(&mut broker, &connect.write()).await;
    let mine: Arc<[Filter]> = Filter::read("a/#").into_iter().collect();
    let rights = Rights {
      publish: Some(Arc::clone(&mine)),
      subscribe: Some(mine),
    };
    let heard: Arc<Mutex<Vec<String>>> = Arc::default();
    let hear = {
      let heard = Arc::clone(&heard);
      move |event: Event<'_>| {
        let mut heard = heard.lock().expect("nobody panicked");
        heard.push(format!("{event:?}"));
      }
    };
    let (leave, left) = oneshot::channel::<()>();
    let carried = tokio::spawn(async move {
      let between = Between {
        client,
        rest: BytesMut::new(),
        broker: server,
      };
      let left = async {
        if left.await.is_err() {
          std::future::pending::<()>().await;
        }
      };
      let pace = |_| Duration::ZERO;
      carry(between, &connect, rights, limits, pace, hear, left).await
    });
    if version == 4 {
      exactly(&mut device, yes).await;
    }
    Talk {
      device,
      broker,
      leave,
      carried,
      heard,
    }
  }

  const YES: &[u8] = &[0x20, 2, 0, 0];

  #[tokio::test]
  async fn only_allowed_messages_reach_the_broker() {
    let mut talk = start(4, LIMITS, YES).await;
    let foreign = b"\x32\x07\0\x01b\0\x07hi";
    let mine = b"\x30\x06\0\x03a/bx";
    for byte in [&foreign[..], mine, b"\xe0\0"].concat() {
      let sent = talk.device.write_all(&[byte]).await;
      sent.expect("it is open");
    }
    exactly(&mut talk.device, &[0x40, 2, 0, 7]).await;
    let mut all = Vec::new();
    talk.broker.read_to_end(&mut all).await.expect("the rest");
    assert_eq!(all, [&mine[..], b"\xe0\0"].concat());
    let carried = talk.carried.await.expect("no panic");
    assert_eq!(carried.end, End::Done);
    let heard = talk.heard.lock().expect("nobody panicked");
    assert_eq!(*heard, ["RefusedMessage(\"b\")", "Published"]);
  }

  #[tokio::test]
  async fn strict_devices_have_to_go_after_a_foreign_message() {
    let limits = Limits {
      strict: true,
      ..LIMITS
    };
    let mut talk = start(5, limits, &[0x20, 3, 0, 0, 0]).await;
    talk
      .device
      .write_all(b"\x30\x04\0\x01b\0")
      .await
      .expect("it is open");
    exactly(&mut talk.device, &[0x20, 8, 0, 0, 5, 0x27, 0, 0, 0, 100]).await;
    exactly(&mut talk.device, &[0xe0, 1, 0x87]).await;
    let carried = talk.carried.await.expect("no panic");
    assert_eq!(carried.end, End::Bad(Bad::NOT_ALLOWED));
  }

  #[tokio::test]
  async fn a_message_that_is_too_large_is_refused_before_it_comes() {
    let mut talk = start(4, LIMITS, YES).await;
    let sent = talk.device.write_all(&[0x30, 99]).await;
    sent.expect("it is open");
    let carried = talk.carried.await.expect("no panic");
    assert_eq!(carried.end, End::Bad(Bad::TOO_LARGE));
    let mut small = start(4, LIMITS, YES).await;
    let sent = small.device.write_all(&[0x30, 98]).await;
    sent.expect("it is open");
    drop(small.device);
    let carried = small.carried.await.expect("no panic");
    assert_eq!(carried.end, End::Gone);
  }

  #[tokio::test]
  async fn leaves_politely_between_two_packets() {
    let mut talk = start(4, LIMITS, YES).await;
    let half = talk.device.write_all(b"\x30\x04\0\x01").await;
    half.expect("it is open");
    exactly(&mut talk.broker, b"").await;
    talk.leave.send(()).expect("somebody listens");
    talk.device.write_all(b"ax").await.expect("it is open");
    let mut all = Vec::new();
    talk.broker.read_to_end(&mut all).await.expect("the rest");
    let last = all.len() - 2;
    assert_eq!(all.get(last..), Some(&b"\xe0\0"[..]));
    assert!(all.is_empty() || all.len() == 2 || all.starts_with(b"\x30\x04\0\x01ax"));
    let carried = talk.carried.await.expect("no panic");
    assert_eq!(carried.end, End::Left);
  }

  #[tokio::test(start_paused = true)]
  async fn a_silent_device_is_gone_after_one_and_a_half_times_its_promise() {
    let talk = start(4, LIMITS, YES).await;
    let started = Instant::now();
    let carried = talk.carried.await.expect("no panic");
    assert_eq!(carried.end, End::Silent);
    let waited = started.elapsed().as_secs();
    assert!((14..=16).contains(&waited), "{waited}");
  }

  #[tokio::test(start_paused = true)]
  async fn fast_devices_have_to_wait() {
    let limits = Limits {
      messages_per_second: Some(10),
      ..LIMITS
    };
    let mut talk = start(4, limits, YES).await;
    let started = Instant::now();
    let message = b"\x30\x04\0\x01ax";
    for _ in 0..30 {
      talk.device.write_all(message).await.expect("it is open");
    }
    exactly(&mut talk.broker, &message.repeat(30)).await;
    let waited = started.elapsed().as_millis();
    // Ten come at once, and the others at their pace.
    assert!((1800..=2100).contains(&waited), "{waited}");
  }

  #[tokio::test]
  async fn a_broker_that_takes_nobody_is_none() {
    for (version, no) in [
      (4, &[0x20, 2, 0, 3][..]),
      (5, &[0x20, 3, 0, 0x88, 0]),
      (4, b"HTTP"),
    ] {
      let (mut broker, server) = duplex(4096);
      broker.write_all(no).await.expect("it is open");
      let met = Broker::meet(server, &connect(version)).await;
      assert!(met.is_err(), "{no:?}");
    }
  }

  #[tokio::test]
  async fn packets_of_the_wrong_side_end_it() {
    for packet in [
      &b"\x20\x02\0\0"[..],
      b"\x90\x03\0\x01\0",
      b"\xd0\0",
      b"\xf0\0",
    ] {
      let mut talk = start(4, LIMITS, YES).await;
      talk.device.write_all(packet).await.expect("it is open");
      let carried = talk.carried.await.expect("no panic");
      assert!(matches!(carried.end, End::Bad(_)), "{packet:?}");
    }
  }
}
