//! Both ends of `WebTransport` sessions, written byte by byte, so that the gateway doesn't only
//! understand itself.

use std::net::SocketAddr;
use std::sync::Arc;

use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Connection, RecvStream, SendStream};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::tools::{Files, SOON};

pub const CLOSE: u64 = 0x2843;
pub const DRAIN: u64 = 0x78ae;
/// Three of the settings that Chromium sends: extended CONNECT, datagrams, sessions.
const SETTINGS: [(u64, u64); 3] = [(0x08, 1), (0x33, 1), (0x2b60_3742, 1)];

pub fn number(value: u64) -> Vec<u8> {
  let (length, bits) = match value {
    0..0x40 => (1, 0),
    0x40..0x4000 => (2, 1),
    0x4000..0x4000_0000 => (4, 2),
    _ => (8, 3),
  };
  let value = value | (bits << (length * 8 - 2));
  value.to_be_bytes()[8 - length..].to_vec()
}

pub fn frame(kind: u64, content: &[u8]) -> Vec<u8> {
  let length = content.len() as u64;
  [number(kind), number(length), content.to_vec()].concat()
}

/// Header fields without any compression (RFC 9204, section 4.5.6).
fn fields(all: &[(&str, &str)]) -> Vec<u8> {
  let mut bytes = vec![0, 0];
  for (name, value) in all {
    // Lengths of names have three bits here, those of values seven.
    let length = u8::try_from(name.len()).expect("a short name");
    match length.checked_sub(7) {
      None => bytes.push(0x20 | length),
      Some(more) => bytes.extend([0x27, more]),
    }
    bytes.extend(name.as_bytes());
    bytes.push(u8::try_from(value.len()).expect("a short value"));
    bytes.extend(value.as_bytes());
  }
  bytes
}

async fn read_number(stream: &mut RecvStream) -> Option<u64> {
  let mut first = [0];
  stream.read_exact(&mut first).await.ok()?;
  let mut rest = vec![0; (1 << (first[0] >> 6)) - 1];
  stream.read_exact(&mut rest).await.ok()?;
  let start = u64::from(first[0] & 0x3f);
  Some(
    rest
      .iter()
      .fold(start, |all, byte| all << 8 | u64::from(*byte)),
  )
}

async fn read_frame(stream: &mut RecvStream) -> Option<(u64, Vec<u8>)> {
  let kind = read_number(stream).await?;
  let length = read_number(stream).await?;
  let mut content = vec![0; usize::try_from(length).expect("a length")];
  stream.read_exact(&mut content).await.ok()?;
  Some((kind, content))
}

/// One end of a session.
pub struct End {
  pub quic: Connection,
  pub id: u64,
  pub send: SendStream,
  pub receive: RecvStream,
}

impl End {
  pub async fn open_both(&self) -> (SendStream, RecvStream) {
    let (mut send, receive) = self.quic.open_bi().await.expect("a stream");
    let head = [number(0x41), number(self.id)].concat();
    send.write_all(&head).await.expect("a write");
    (send, receive)
  }

  pub async fn open_one(&self) -> SendStream {
    let mut send = self.quic.open_uni().await.expect("a stream");
    let head = [number(0x54), number(self.id)].concat();
    send.write_all(&head).await.expect("a write");
    send
  }

  pub fn send_datagram(&self, content: &[u8]) {
    let datagram = [number(self.id / 4), content.to_vec()].concat();
    self
      .quic
      .send_datagram(datagram.into())
      .expect("a datagram");
  }

  pub async fn datagram(&self) -> Vec<u8> {
    let datagram = timeout(SOON, self.quic.read_datagram()).await;
    let datagram = datagram.expect("a datagram in time").expect("one");
    let start = number(self.id / 4);
    assert!(datagram.starts_with(&start), "of another session");
    datagram[start.len()..].to_vec()
  }

  /// The next stream of the session that the other end opens.
  pub async fn accept_both(&self) -> (SendStream, RecvStream) {
    let accepted = timeout(SOON, self.quic.accept_bi()).await;
    let (send, mut receive) = accepted.expect("a stream in time").expect("one");
    assert_eq!(read_number(&mut receive).await, Some(0x41));
    assert_eq!(read_number(&mut receive).await, Some(self.id));
    (send, receive)
  }

  pub async fn accept_one(&self) -> RecvStream {
    loop {
      let accepted = timeout(SOON, self.quic.accept_uni()).await;
      let mut receive = accepted.expect("a stream in time").expect("one");
      // The others are those of HTTP/3.
      if read_number(&mut receive).await == Some(0x54) {
        assert_eq!(read_number(&mut receive).await, Some(self.id));
        return receive;
      }
    }
  }

  /// A message about the session.
  pub async fn say(&mut self, kind: u64, content: &[u8]) {
    let data = frame(0, &frame(kind, content));
    self.send.write_all(&data).await.expect("a write");
  }

  /// The next message, or `None` at the end of the session.
  pub async fn hear(&mut self) -> Option<(u64, Vec<u8>)> {
    let next = timeout(SOON, read_frame(&mut self.receive)).await;
    let (kind, data) = next.expect("a message in time")?;
    assert_eq!(kind, 0, "only data");
    let kind = u64::from_be_bytes(match data.first()? >> 6 {
      0 => [0, 0, 0, 0, 0, 0, 0, data[0]],
      1 => [0, 0, 0, 0, 0, 0, data[0] & 0x3f, data[1]],
      2 => [0, 0, 0, 0, data[0] & 0x3f, data[1], data[2], data[3]],
      _ => panic!("not used"),
    });
    let start = number(kind).len() + 1;
    Some((kind, data[start..].to_vec()))
  }
}

async fn say_settings(quic: &Connection) -> SendStream {
  let mut control = quic.open_uni().await.expect("a stream");
  let settings: Vec<u8> = SETTINGS
    .iter()
    .flat_map(|(name, value)| [number(*name), number(*value)].concat())
    .collect();
  let start = [number(0), frame(4, &settings)].concat();
  control.write_all(&start).await.expect("a write");
  control
}

/// Asks for a session, and returns it with the start of the answer.
pub async fn ask(quic: &Connection, path: &str) -> (End, Vec<u8>) {
  // The connection may be used for more than one, but it says its settings once.
  if quic.stable_id() != LAST.replace(quic.stable_id()) {
    let control = say_settings(quic).await;
    // It lives as long as the connection.
    std::mem::forget(control);
  }
  let (mut send, mut receive) = quic.open_bi().await.expect("a stream");
  let id = quinn::VarInt::from(send.id()).into_inner();
  let head = fields(&[
    (":method", "CONNECT"),
    (":scheme", "https"),
    (":authority", "shop.test"),
    (":path", path),
    (":protocol", "webtransport"),
    ("origin", "https://shop.test"),
  ]);
  send.write_all(&frame(1, &head)).await.expect("a write");
  let answer = timeout(SOON, read_frame(&mut receive)).await;
  let answer = answer.expect("an answer in time").expect("an answer");
  assert_eq!(answer.0, 1, "a head");
  let end = End {
    quic: quic.clone(),
    id,
    send,
    receive,
  };
  (end, answer.1)
}

thread_local! {
  static LAST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether a head says status 200, which has a number of its own.
pub fn is_yes(head: &[u8]) -> bool {
  head.get(2) == Some(&(0xc0 | 25))
}

fn listen(files: &Files) -> (quinn::Endpoint, SocketAddr) {
  let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
  let certificate = CertificateDer::from_pem_file(files.0.join("shop.pem"));
  let key = PrivateKeyDer::from_pem_file(files.0.join("shop.key"));
  let mut tls = rustls::ServerConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(
      vec![certificate.expect("a certificate")],
      key.expect("a key"),
    )
    .expect("TLS");
  tls.alpn_protocols = vec![b"h3".to_vec()];
  let crypto = QuicServerConfig::try_from(tls).expect("TLS 1.3");
  let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
  let any = "127.0.0.1:0".parse().expect("an address");
  let endpoint = quinn::Endpoint::server(config, any).expect("a socket");
  let address = endpoint.local_addr().expect("an address");
  (endpoint, address)
}

/// A server without sessions. Each connection answers one request and breaks at the next.
pub fn server_for_one(files: &Files) -> SocketAddr {
  let (endpoint, address) = listen(files);
  tokio::spawn(async move {
    while let Some(incoming) = endpoint.accept().await {
      let Ok(quic) = incoming.await else { continue };
      tokio::spawn(async move {
        let _control = say_settings(&quic).await;
        let Ok((mut send, mut receive)) = quic.accept_bi().await else {
          return;
        };
        read_frame(&mut receive).await.expect("a request");
        let yes = frame(1, &[0, 0, 0xc0 | 25]);
        send.write_all(&yes).await.expect("a write");
        send.finish().expect("open");
        let _ = quic.accept_bi().await;
        quic.close(quinn::VarInt::from_u32(0x102), b"");
      });
    }
  });
  address
}

/// A server that takes every session, or refuses all with status 403.
pub fn server(files: &Files, takes: bool) -> (SocketAddr, mpsc::Receiver<End>) {
  let (endpoint, address) = listen(files);
  let (sender, sessions) = mpsc::channel(10);
  tokio::spawn(async move {
    while let Some(incoming) = endpoint.accept().await {
      let Ok(quic) = incoming.await else { continue };
      let sender = sender.clone();
      tokio::spawn(async move {
        let _control = say_settings(&quic).await;
        let Ok((mut send, mut receive)) = quic.accept_bi().await else {
          return;
        };
        let id = quinn::VarInt::from(send.id()).into_inner();
        let head = read_frame(&mut receive).await.expect("a request");
        assert_eq!(head.0, 1);
        let status = if takes { 25 } else { 65 };
        // Numbers from 63 on go on in the next byte.
        let status = if status < 63 {
          vec![0, 0, 0xc0 | status]
        } else {
          vec![0, 0, 0xff, status - 63]
        };
        send.write_all(&frame(1, &status)).await.expect("a write");
        if !takes {
          let _ = send.finish();
        }
        let end = End {
          quic: quic.clone(),
          id,
          send,
          receive,
        };
        let _ = sender.send(end).await;
        quic.closed().await;
      });
    }
  });
  (address, sessions)
}
