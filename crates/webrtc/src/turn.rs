//! Packets of calls inside a TCP or TLS connection, for clients in networks without UDP (TURN,
//! RFC 8656). A usual relay sends them anywhere. This one only knows the addresses of the gateway,
//! which decides about each packet as if it had come over UDP.

use std::collections::HashMap;
use std::fmt::Write;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::{hmac, rand};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use bytes::{Buf, Bytes, BytesMut};
use md5::{Digest, Md5};

use crate::stun::{Message, Writer};

const REALM: &str = "limentin";
/// How long the relay is there without a refresh.
const LIFETIME: Duration = Duration::from_secs(600);
const UDP: u8 = 17;

const BINDING: u16 = 0x0001;
const ALLOCATE: u16 = 0x0003;
const REFRESH: u16 = 0x0004;
const PERMIT: u16 = 0x0008;
const BIND_CHANNEL: u16 = 0x0009;
const SEND: u16 = 0x0016;
const DATA_CAME: u16 = 0x0017;
const YES: u16 = 0x0100;
const NO: u16 = 0x0110;

const USERNAME: u16 = 0x0006;
const ERROR: u16 = 0x0009;
const CHANNEL: u16 = 0x000c;
const LIFETIME_LEFT: u16 = 0x000d;
const PEER: u16 = 0x0012;
const DATA: u16 = 0x0013;
const REALM_NAME: u16 = 0x0014;
const NONCE: u16 = 0x0015;
const RELAYED: u16 = 0x0016;
const FAMILY: u16 = 0x0017;
const TRANSPORT: u16 = 0x0019;
const MAPPED: u16 = 0x0020;

/// Signs passwords in the way that other relays do too, so that a program can give them out by
/// itself: the name is when it ends, in seconds since 1970, and the password is the HMAC-SHA1 of the
/// name in Base64.
#[derive(Clone)]
pub struct Secret(hmac::Key);

impl Secret {
  #[must_use]
  pub fn new(bytes: &[u8]) -> Self {
    Self(hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, bytes))
  }

  /// One that nobody else knows. `None` when the system has no random numbers.
  #[must_use]
  pub fn random() -> Option<Self> {
    let mut bytes = [0; 32];
    rand::fill(&mut bytes).ok()?;
    Some(Self::new(&bytes))
  }
}

/// Who may use the relay, and what for.
#[derive(Clone)]
pub struct Terms {
  pub secret: Secret,
  /// The addresses of the gateway for calls.
  pub ours: Vec<SocketAddr>,
}

impl Terms {
  /// A name and a password that work for so long.
  #[must_use]
  pub fn password_for(&self, lifetime: Duration) -> (String, String) {
    let name = (since_1970() + lifetime).as_secs().to_string();
    let password = self.password(&name);
    (name, password)
  }

  fn password(&self, name: &str) -> String {
    BASE64_STANDARD.encode(hmac::sign(&self.secret.0, name.as_bytes()))
  }

  /// What signs the messages of this name, if it still counts.
  fn key(&self, name: &str) -> Option<[u8; 16]> {
    // Something else may follow, such as who it is for.
    let end = name.split(':').next()?.parse().ok()?;
    if Duration::from_secs(end) < since_1970() {
      return None;
    }
    let password = self.password(name);
    Some(Md5::digest(format!("{name}:{REALM}:{password}")).into())
  }
}

fn since_1970() -> Duration {
  let now = SystemTime::now().duration_since(UNIX_EPOCH);
  now.unwrap_or_default()
}

/// The connection makes no sense, or its time is over.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Broken;

/// What a message leads to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Step {
  /// For the client.
  Answer(Vec<u8>),
  /// A packet for an address of the gateway.
  Packet(SocketAddr, Bytes),
  Nothing,
  /// The client is done. The answer goes out first.
  Goodbye(Vec<u8>),
}

/// The relay of one connection.
pub struct Tunnel {
  terms: Terms,
  client: SocketAddr,
  nonce: String,
  /// Once the client has shown a password.
  open: Option<Open>,
}

struct Open {
  key: [u8; 16],
  until: Instant,
  channels: HashMap<u16, SocketAddr>,
}

impl Tunnel {
  #[must_use]
  pub fn new(terms: Terms, client: SocketAddr) -> Self {
    let mut random = [0; 16];
    let mut nonce = String::new();
    if rand::fill(&mut random).is_ok() {
      for byte in random {
        let _ = write!(nonce, "{byte:02x}");
      }
    }
    Self {
      terms,
      client,
      nonce,
      open: None,
    }
  }

  /// When it is over without a refresh. `None` before it has begun.
  #[must_use]
  pub fn until(&self) -> Option<Instant> {
    self.open.as_ref().map(|open| open.until)
  }

  /// Takes the next message out of what came. `None` when it isn't complete yet.
  ///
  /// # Errors
  /// When this can't be a relay any more.
  pub fn take(&mut self, bytes: &mut BytesMut) -> Result<Option<Step>, Broken> {
    let Some(head) = bytes.first_chunk::<4>() else {
      return Ok(None);
    };
    let [c1, c0, l1, l0] = *head;
    let length = usize::from(u16::from_be_bytes([l1, l0]));
    let is_channel = matches!(c1, 0x40..=0x4f);
    let may_come = if is_channel {
      self.open.is_some()
    } else {
      c1 <= 3
    };
    if !may_come {
      return Err(Broken);
    }
    let padded = length.next_multiple_of(4);
    let whole = if is_channel { 4 + padded } else { 20 + length };
    if bytes.len() < whole {
      return Ok(None);
    }
    let mut message = bytes.split_to(whole).freeze();
    if !is_channel {
      return self.read(&message).map(Some).ok_or(Broken);
    }
    message.advance(4);
    message.truncate(length);
    let channel = u16::from_be_bytes([c1, c0]);
    let peer = self
      .open
      .as_ref()
      .and_then(|open| open.channels.get(&channel));
    Ok(Some(match peer {
      Some(peer) => Step::Packet(*peer, message),
      None => Step::Nothing,
    }))
  }

  /// Puts a packet of the gateway into a message for the client.
  #[must_use]
  pub fn wrap(&self, from: SocketAddr, packet: &[u8]) -> Vec<u8> {
    let channels = self.open.iter().flat_map(|open| &open.channels);
    let mut channels = channels.filter(|(_, peer)| **peer == from);
    if let Some((channel, _)) = channels.next() {
      let length = u16::try_from(packet.len()).unwrap_or(u16::MAX);
      let mut message = channel.to_be_bytes().to_vec();
      message.extend(length.to_be_bytes());
      message.extend(packet);
      message.resize(message.len().next_multiple_of(4), 0);
      return message;
    }
    let mut id = [0; 12];
    let _ = rand::fill(&mut id);
    let message = Writer::new(DATA_CAME, id);
    message.add_address(PEER, from).add(DATA, packet).finish()
  }

  fn read(&mut self, bytes: &Bytes) -> Option<Step> {
    let message = Message::read(bytes)?;
    match message.code {
      BINDING => {
        let answer = Writer::new(BINDING | YES, message.id).add_address(MAPPED, self.client);
        Some(Step::Answer(answer.finish()))
      }
      SEND => {
        let packet = self.open.as_ref().and_then(|_| {
          let peer = message.address(PEER)?;
          let data = message.value(DATA)?;
          let is_ours = self.terms.ours.contains(&peer);
          is_ours.then(|| Step::Packet(peer, bytes.slice_ref(data)))
        });
        Some(packet.unwrap_or(Step::Nothing))
      }
      ALLOCATE | REFRESH | PERMIT | BIND_CHANNEL => {
        let key = self.key(&message);
        let result = key
          .ok_or((401, "Unauthorized"))
          .and_then(|key| Ok((key, self.answer(&message, key)?)));
        Some(match result {
          Ok((key, answer)) => {
            let answer = answer.sign(&key).finish();
            if self.open.is_some() {
              Step::Answer(answer)
            } else {
              Step::Goodbye(answer)
            }
          }
          Err((code, why)) => Step::Answer(self.refuse(&message, code, why)),
        })
      }
      // Requests that nobody knows get no answer, and the rest needs none.
      _ => Some(Step::Nothing),
    }
  }

  fn refuse(&self, message: &Message<'_>, code: u16, why: &str) -> Vec<u8> {
    let [class, number] = [code / 100, code % 100].map(|part| u8::try_from(part).unwrap_or(0));
    let reason = [&[0, 0, class, number], why.as_bytes()].concat();
    let mut answer = Writer::new(message.code | NO, message.id).add(ERROR, &reason);
    if code == 401 {
      let nonce = self.nonce.as_bytes();
      answer = answer.add(REALM_NAME, REALM.as_bytes()).add(NONCE, nonce);
    }
    answer.finish()
  }

  /// The one that signed the message, if it was somebody who may be here.
  fn key(&self, message: &Message<'_>) -> Option<[u8; 16]> {
    let is_new = message.value(NONCE)? == self.nonce.as_bytes();
    let key = match &self.open {
      // Its password may end in the meantime.
      Some(open) => open.key,
      None => {
        let name = std::str::from_utf8(message.value(USERNAME)?).ok()?;
        self.terms.key(name)?
      }
    };
    (is_new && message.is_signed_with(&key)).then_some(key)
  }

  fn answer(
    &mut self,
    message: &Message<'_>,
    key: [u8; 16],
  ) -> Result<Writer, (u16, &'static str)> {
    let yes = Writer::new(message.code | YES, message.id);
    let peer = |peer: Option<SocketAddr>| {
      let peer = peer.ok_or((400, "Bad Request"))?;
      if self.terms.ours.contains(&peer) {
        Ok(peer)
      } else {
        Err((403, "Forbidden"))
      }
    };
    if message.code == ALLOCATE {
      if self.open.is_some() {
        return Err((437, "Allocation Mismatch"));
      }
      if message.value(TRANSPORT).and_then(<[u8]>::first) != Some(&UDP) {
        return Err((442, "Unsupported Transport Protocol"));
      }
      let family = message.value(FAMILY).and_then(<[u8]>::first).copied();
      let relayed = self.relayed(family);
      let relayed = relayed.ok_or((440, "Address Family not Supported"))?;
      self.open = Some(Open {
        key,
        until: Instant::now() + LIFETIME,
        channels: HashMap::new(),
      });
      return Ok(
        yes
          .add_address(RELAYED, relayed)
          .add(LIFETIME_LEFT, &seconds(LIFETIME))
          .add_address(MAPPED, self.client),
      );
    }
    let open = self.open.as_mut();
    let open = open.ok_or((437, "Allocation Mismatch"))?;
    match message.code {
      REFRESH => {
        if message.value(LIFETIME_LEFT) == Some(&[0; 4]) {
          self.open = None;
          return Ok(yes.add(LIFETIME_LEFT, &[0; 4]));
        }
        open.until = Instant::now() + LIFETIME;
        Ok(yes.add(LIFETIME_LEFT, &seconds(LIFETIME)))
      }
      PERMIT => peer(message.address(PEER)).map(|_| yes),
      _ => {
        let peer = peer(message.address(PEER))?;
        let channel = message.value(CHANNEL).and_then(<[u8]>::first_chunk::<2>);
        let channel = channel.map(|bytes| u16::from_be_bytes(*bytes));
        let channel = channel.filter(|channel| (0x4000..=0x4fff).contains(channel));
        let channel = channel.ok_or((400, "Bad Request"))?;
        let is_taken = |(other, to): (&u16, &SocketAddr)| (*other == channel) != (*to == peer);
        if open.channels.iter().any(is_taken) {
          return Err((400, "Bad Request"));
        }
        open.channels.insert(channel, peer);
        Ok(yes)
      }
    }
  }

  /// Where the client is, as others would see it. The gateway hides it from servers, so it only has
  /// to be an address of the right family that no other client has.
  fn relayed(&self, family: Option<u8>) -> Option<SocketAddr> {
    let ips = || self.terms.ours.iter().map(SocketAddr::ip);
    let ip = match family {
      Some(1) => ips().find(IpAddr::is_ipv4),
      Some(2) => ips().find(IpAddr::is_ipv6),
      _ => ips().find(IpAddr::is_ipv4).or_else(|| ips().next()),
    };
    Some(SocketAddr::new(ip?, self.client.port()))
  }
}

fn seconds(time: Duration) -> [u8; 4] {
  u32::try_from(time.as_secs())
    .unwrap_or(u32::MAX)
    .to_be_bytes()
}

#[cfg(test)]
mod tests {
  use super::*;

  const OURS: &str = "203.0.113.7:443";
  const CLIENT: &str = "198.51.100.9:5000";
  const ID: [u8; 12] = [7; 12];

  fn address(text: &str) -> SocketAddr {
    text.parse().expect("an address")
  }

  fn tunnel() -> Tunnel {
    let ours = vec![address(OURS), address("[2001:db8::7]:443")];
    let secret = Secret::new(b"secret");
    Tunnel::new(Terms { secret, ours }, address(CLIENT))
  }

  /// Sends a message and reads the answer.
  fn ask(tunnel: &mut Tunnel, message: Vec<u8>) -> (u16, Vec<u8>) {
    let mut bytes = BytesMut::from(&message[..]);
    match tunnel.take(&mut bytes) {
      Ok(Some(Step::Answer(answer) | Step::Goodbye(answer))) => {
        let read = Message::read(&answer).expect("a message");
        assert_eq!(read.id, ID);
        (read.code, answer)
      }
      other => panic!("no answer but {other:?}"),
    }
  }

  fn error(answer: &(u16, Vec<u8>)) -> u16 {
    let message = Message::read(&answer.1).expect("a message");
    let error = message.value(ERROR).expect("an error");
    u16::from(error[2]) * 100 + u16::from(error[3])
  }

  /// With everything that shows who the client is.
  fn signed(tunnel: &Tunnel, name: &str, message: Writer) -> Vec<u8> {
    let password = tunnel.terms.password(name);
    let key = Md5::digest(format!("{name}:{REALM}:{password}"));
    message
      .add(USERNAME, name.as_bytes())
      .add(REALM_NAME, REALM.as_bytes())
      .add(NONCE, tunnel.nonce.as_bytes())
      .sign(&key)
      .finish()
  }

  fn allocate() -> Writer {
    Writer::new(ALLOCATE, ID).add(TRANSPORT, &[UDP, 0, 0, 0])
  }

  fn open() -> (Tunnel, String) {
    let mut tunnel = tunnel();
    let (name, _) = tunnel.terms.password_for(LIFETIME);
    let message = signed(&tunnel, &name, allocate());
    let (code, answer) = ask(&mut tunnel, message);
    assert_eq!(code, ALLOCATE | YES);
    let answer = Message::read(&answer).expect("a message");
    assert_eq!(answer.address(RELAYED), Some(address("203.0.113.7:5000")));
    assert_eq!(answer.address(MAPPED), Some(address(CLIENT)));
    (tunnel, name)
  }

  #[test]
  fn only_somebody_with_a_password_gets_a_relay() {
    let mut tunnel = tunnel();
    let answer = ask(&mut tunnel, allocate().finish());
    assert_eq!((answer.0, error(&answer)), (ALLOCATE | NO, 401));
    let message = Message::read(&answer.1).expect("a message");
    assert_eq!(message.value(NONCE), Some(tunnel.nonce.as_bytes()));
    let old = signed(&tunnel, "1000000000", allocate());
    assert_eq!(error(&ask(&mut tunnel, old)), 401, "its time is over");
    let (name, _) = tunnel.terms.password_for(LIFETIME);
    let mut foreign = signed(&tunnel, &name, allocate());
    foreign[50] ^= 1;
    assert_eq!(error(&ask(&mut tunnel, foreign)), 401);
    assert!(tunnel.open.is_none());
    let good = signed(&tunnel, &format!("{name}:kevin"), allocate());
    assert_eq!(ask(&mut tunnel, good).0, ALLOCATE | YES);
  }

  #[test]
  fn packets_only_reach_the_gateway() {
    let (mut tunnel, name) = open();
    for (to, wanted) in [
      (OURS, None),
      ("203.0.113.7:22", Some(403)),
      ("10.0.0.1:443", Some(403)),
    ] {
      let message = Writer::new(PERMIT, ID).add_address(PEER, address(to));
      let message = signed(&tunnel, &name, message);
      let answer = ask(&mut tunnel, message);
      let refused = (answer.0 == PERMIT | NO).then(|| error(&answer));
      assert_eq!(refused, wanted, "{to}");
      let send = Writer::new(SEND, ID).add_address(PEER, address(to));
      let mut bytes = BytesMut::from(&send.add(DATA, b"hello").finish()[..]);
      let packet = Step::Packet(address(to), Bytes::from_static(b"hello"));
      let wanted = if wanted.is_none() {
        packet
      } else {
        Step::Nothing
      };
      assert_eq!(tunnel.take(&mut bytes), Ok(Some(wanted)));
    }
  }

  #[test]
  fn channels_are_short_ways_to_the_same_address() {
    let (mut tunnel, name) = open();
    let long = tunnel.wrap(address(OURS), b"hello");
    let long = Message::read(&long).expect("a message");
    assert_eq!(long.value(DATA), Some(&b"hello"[..]));
    let bind = |channel: [u8; 2], to: &str| {
      let message = Writer::new(BIND_CHANNEL, ID).add_address(PEER, address(to));
      message.add(CHANNEL, &[channel[0], channel[1], 0, 0])
    };
    let mut ask = |message| {
      let message = signed(&tunnel, &name, message);
      ask(&mut tunnel, message).0
    };
    assert_eq!(ask(bind([0x40, 1], "10.0.0.1:443")), BIND_CHANNEL | NO);
    assert_eq!(ask(bind([0x30, 1], OURS)), BIND_CHANNEL | NO);
    assert_eq!(ask(bind([0x40, 1], OURS)), BIND_CHANNEL | YES);
    assert_eq!(ask(bind([0x40, 1], OURS)), BIND_CHANNEL | YES, "again");
    assert_eq!(ask(bind([0x40, 2], OURS)), BIND_CHANNEL | NO);
    let short = tunnel.wrap(address(OURS), b"hello");
    assert_eq!(short, *b"\x40\x01\x00\x05hello\0\0\0");
    let packet = Step::Packet(address(OURS), Bytes::from_static(b"hello"));
    let mut bytes = BytesMut::from(&short[..]);
    assert_eq!(tunnel.take(&mut bytes), Ok(Some(packet)));
    assert!(bytes.is_empty());
  }

  #[test]
  fn a_client_can_stay_longer_or_leave() {
    let (mut tunnel, name) = open();
    let refresh = |left: u32| Writer::new(REFRESH, ID).add(LIFETIME_LEFT, &left.to_be_bytes());
    let message = signed(&tunnel, &name, refresh(600));
    assert_eq!(ask(&mut tunnel, message).0, REFRESH | YES);
    let again = signed(&tunnel, &name, allocate());
    assert_eq!(error(&ask(&mut tunnel, again)), 437);
    let message = signed(&tunnel, &name, refresh(0));
    let step = tunnel.take(&mut BytesMut::from(&message[..]));
    assert!(matches!(step, Ok(Some(Step::Goodbye(_)))), "{step:?}");
    assert_eq!(tunnel.until(), None);
  }

  #[test]
  fn waits_for_the_rest_and_ends_with_nonsense() {
    let message = allocate().finish();
    let mut tunnel = tunnel();
    for length in 0..message.len() {
      let mut bytes = BytesMut::from(&message[..length]);
      assert_eq!(tunnel.take(&mut bytes), Ok(None), "{length} bytes");
      assert_eq!(bytes.len(), length);
    }
    for wrong in [
      &b"GET / HTTP/1.1\r\n\r\n"[..],
      &[0, 3, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ] {
      assert_eq!(tunnel.take(&mut BytesMut::from(wrong)), Err(Broken));
    }
    // A channel that nobody opened: nonsense from a stranger, a packet too many from a client.
    let early = || BytesMut::from(&b"\x40\x01\x00\x01x\0\0\0"[..]);
    assert_eq!(tunnel.take(&mut early()), Err(Broken));
    let (mut tunnel, _) = open();
    assert_eq!(tunnel.take(&mut early()), Ok(Some(Step::Nothing)));
  }
}
