//! WebSockets on their way through: the request that starts one, and the frames after it.
//! The gateway reads only the borders of frames, never what is in them.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use hyper::ext::Protocol;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

const BUFFER: usize = 16 * 1024;
/// "Going away", the code for a server that stops. What a client sends has to be masked, and a mask
/// of zeros is one.
pub const GOODBYE_TO_BACKEND: [u8; 8] = [0x88, 0x82, 0, 0, 0, 0, 0x03, 0xe9];
pub const GOODBYE_TO_CLIENT: [u8; 4] = [0x88, 2, 0x03, 0xe9];
/// For the other end to say goodbye too.
pub const GOODBYE: Duration = Duration::from_secs(2);

/// How a client asked for a WebSocket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Asked {
  /// `GET` with `Upgrade: websocket` (RFC 6455).
  Http1,
  /// `CONNECT` with a protocol (RFC 8441).
  Http2,
}

/// Whether this request starts a WebSocket. An HTTP/2 one is rewritten as the HTTP/1 request that
/// backends know.
pub fn asks_for_websocket(parts: &mut Parts) -> Option<Asked> {
  let protocol = parts.extensions.remove::<Protocol>();
  if parts.method == Method::CONNECT {
    protocol.filter(|protocol| protocol.as_str().eq_ignore_ascii_case("websocket"))?;
    parts.method = Method::GET;
    let key = BASE64_STANDARD.encode(fastrand::u128(..).to_be_bytes());
    let key = HeaderValue::from_str(&key).ok()?;
    parts.headers.insert(header::SEC_WEBSOCKET_KEY, key);
    return Some(Asked::Http2);
  }
  (parts.method == Method::GET && is_websocket(&parts.headers)).then_some(Asked::Http1)
}

fn is_websocket(headers: &HeaderMap) -> bool {
  let has = |name, wanted: &str| {
    headers
      .get_all(name)
      .iter()
      .filter_map(|value| value.to_str().ok())
      .flat_map(|value| value.split(','))
      .any(|value| value.trim().eq_ignore_ascii_case(wanted))
  };
  has(header::CONNECTION, "upgrade") && has(header::UPGRADE, "websocket")
}

/// Asks a backend, after everything about the client's own connection was removed.
pub fn ask_for_websocket(headers: &mut HeaderMap) {
  headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
  headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

/// Turns the yes of a backend into the one that the client understands. `None` if it isn't a yes
/// to a WebSocket.
pub fn accept_websocket(asked: Asked, headers: &mut HeaderMap) -> Option<StatusCode> {
  if !is_websocket(headers) {
    return None;
  }
  crate::remove_connection_headers(headers);
  match asked {
    Asked::Http1 => {
      ask_for_websocket(headers);
      Some(StatusCode::SWITCHING_PROTOCOLS)
    }
    Asked::Http2 => {
      headers.remove(header::SEC_WEBSOCKET_ACCEPT);
      Some(StatusCode::OK)
    }
  }
}

/// The yes to a client whose WebSocket ends here (RFC 6455, section 4.2.2). `None` if it doesn't
/// want to speak `protocol`, or its request is broken.
pub fn open_websocket(
  asked: Asked,
  headers: &HeaderMap,
  protocol: &'static str,
) -> Option<Response<()>> {
  let protocols = headers.get_all(header::SEC_WEBSOCKET_PROTOCOL).iter();
  let mut protocols = protocols.filter_map(|value| value.to_str().ok());
  if !protocols.any(|value| value.split(',').any(|one| one.trim() == protocol)) {
    return None;
  }
  let mut response = Response::new(());
  let answer = response.headers_mut();
  let protocol = HeaderValue::from_static(protocol);
  answer.insert(header::SEC_WEBSOCKET_PROTOCOL, protocol);
  if asked == Asked::Http1 {
    let mut key = headers.get(header::SEC_WEBSOCKET_KEY)?.as_bytes().to_vec();
    key.extend(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let key = BASE64_STANDARD.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, &key));
    answer.insert(header::SEC_WEBSOCKET_ACCEPT, key.parse().ok()?);
    ask_for_websocket(answer);
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
  }
  Some(response)
}

/// Carries frames both ways until one side ends, nothing moves for `idle`, or `stop` turns true.
/// Then both sides get a proper goodbye.
///
/// # Errors
/// When a connection breaks or stays silent.
pub async fn carry_websocket<C, B>(
  client: C,
  backend: B,
  idle: Duration,
  stop: watch::Receiver<bool>,
) -> io::Result<()>
where
  C: AsyncRead + AsyncWrite,
  B: AsyncRead + AsyncWrite,
{
  let (from_client, to_client) = split(client);
  let (from_backend, to_backend) = split(backend);
  let moved = AtomicBool::new(false);
  let both = async {
    tokio::try_join!(
      carry(
        from_client,
        to_backend,
        &GOODBYE_TO_BACKEND,
        stop.clone(),
        &moved
      ),
      carry(
        from_backend,
        to_client,
        &GOODBYE_TO_CLIENT,
        stop.clone(),
        &moved
      ),
    )
  };
  let silence = async {
    loop {
      sleep(idle).await;
      if !moved.swap(false, Ordering::Relaxed) {
        return;
      }
    }
  };
  tokio::select! {
    done = both => done.map(|_| ()),
    () = silence => Err(io::ErrorKind::TimedOut.into()),
  }
}

async fn carry(
  mut from: impl AsyncRead + Unpin,
  mut to: impl AsyncWrite + Unpin,
  goodbye: &[u8],
  mut stop: watch::Receiver<bool>,
  moved: &AtomicBool,
) -> io::Result<()> {
  let mut buffer = vec![0; BUFFER];
  let mut frames = Frames::default();
  loop {
    let stopping = async {
      // Without a sender, nobody will ever stop it.
      if stop.wait_for(|stop| *stop).await.is_err() {
        std::future::pending::<()>().await;
      }
    };
    let count = tokio::select! {
      count = from.read(&mut buffer) => count?,
      // Inside a frame, a goodbye would become a part of it.
      () = stopping, if frames.at_border() => {
        to.write_all(goodbye).await?;
        to.flush().await?;
        // The other end answers with its own goodbye, which nobody needs any more.
        let rest = async { while from.read(&mut buffer).await? > 0 {} io::Result::Ok(()) };
        let _ = timeout(GOODBYE, rest).await;
        return to.shutdown().await;
      }
    };
    moved.store(true, Ordering::Relaxed);
    let bytes = buffer.get(..count).unwrap_or_default();
    if bytes.is_empty() {
      return to.shutdown().await;
    }
    frames.pass(bytes);
    to.write_all(bytes).await?;
    to.flush().await?;
  }
}

/// Follows the frames of one direction.
#[derive(Default)]
struct Frames {
  /// The head of the next frame, as far as it is there.
  head: Vec<u8>,
  /// Bytes of the current frame that are still to come.
  left: u64,
}

impl Frames {
  fn at_border(&self) -> bool {
    self.head.is_empty() && self.left == 0
  }

  fn pass(&mut self, mut bytes: &[u8]) {
    while !bytes.is_empty() {
      if self.left > 0 {
        let here = usize::try_from(self.left).map_or(bytes.len(), |left| left.min(bytes.len()));
        self.left -= here as u64;
        bytes = bytes.get(here..).unwrap_or_default();
        continue;
      }
      if let Some((first, rest)) = bytes.split_first() {
        self.head.push(*first);
        bytes = rest;
      }
      if let Some(length) = length(&self.head) {
        self.left = length;
        self.head.clear();
      }
    }
  }
}

/// The bytes that follow this head, or `None` while it isn't complete.
fn length(head: &[u8]) -> Option<u64> {
  let (start, rest) = head.split_first_chunk::<2>()?;
  let [_, second] = *start;
  let mask = if second & 0x80 == 0 { 0 } else { 4 };
  let (length, rest) = match second & 0x7f {
    126 => {
      let (length, rest) = rest.split_first_chunk::<2>()?;
      (u64::from(u16::from_be_bytes(*length)), rest)
    }
    127 => {
      let (length, rest) = rest.split_first_chunk::<8>()?;
      (u64::from_be_bytes(*length), rest)
    }
    short => (u64::from(short), rest),
  };
  (rest.len() >= mask).then_some(length)
}

#[cfg(test)]
mod tests {
  use tokio::io::duplex;

  use super::*;

  fn parts(method: Method, headers: &[(&'static str, &'static str)]) -> Parts {
    let mut request = http::Request::builder().method(method).uri("/");
    for (name, value) in headers {
      request = request.header(*name, *value);
    }
    request.body(()).expect("a request").into_parts().0
  }

  #[test]
  fn knows_both_ways_to_ask() {
    let upgrade = [
      ("connection", "keep-alive, Upgrade"),
      ("upgrade", "WebSocket"),
    ];
    let mut http1 = parts(Method::GET, &upgrade);
    assert_eq!(asks_for_websocket(&mut http1), Some(Asked::Http1));
    let mut http2 = parts(Method::CONNECT, &[]);
    http2.extensions.insert(Protocol::from_static("websocket"));
    assert_eq!(asks_for_websocket(&mut http2), Some(Asked::Http2));
    assert_eq!(http2.method, Method::GET);
    assert!(http2.headers.contains_key("sec-websocket-key"));
    for (method, headers) in [
      (Method::GET, [("connection", "upgrade"), ("upgrade", "h2c")]),
      (
        Method::GET,
        [("connection", "close"), ("upgrade", "websocket")],
      ),
      (Method::POST, upgrade),
      (Method::CONNECT, upgrade),
    ] {
      assert_eq!(asks_for_websocket(&mut parts(method, &headers)), None);
    }
  }

  #[test]
  fn finds_the_borders_of_frames_however_they_are_cut() {
    let mut bytes = vec![0x81, 0x82, 1, 2, 3, 4, 5, 6];
    bytes.extend([0x82, 126, 1, 0]);
    bytes.extend([7; 256]);
    bytes.extend([0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0]);
    bytes.extend(vec![7; 65536]);
    bytes.extend([0x89, 0]);
    for size in [1, 3, 7, 1000, bytes.len()] {
      let mut frames = Frames::default();
      let mut borders = 0;
      for piece in bytes.chunks(size) {
        frames.pass(piece);
        borders += usize::from(frames.at_border());
      }
      assert!(frames.at_border(), "{size}");
      assert!(size > 1 || borders == 4, "{borders}");
    }
    let mut frames = Frames::default();
    frames.pass(&[0x81, 5, b'h']);
    assert!(!frames.at_border());
  }

  #[tokio::test]
  async fn says_goodbye_to_both_sides_but_not_inside_a_frame() {
    let (mut client, inner) = duplex(1000);
    let (mut backend, other) = duplex(1000);
    let (sender, stop) = watch::channel(false);
    let carrying = tokio::spawn(carry_websocket(inner, other, Duration::from_secs(9), stop));
    backend.write_all(&[0x81, 2, b'h']).await.expect("a write");
    let mut start = [0; 3];
    client.read_exact(&mut start).await.expect("a piece");
    sender.send(true).expect("somebody listens");
    let mut to_backend = [0; 8];
    backend
      .read_exact(&mut to_backend)
      .await
      .expect("a goodbye");
    assert_eq!(to_backend, [0x88, 0x82, 0, 0, 0, 0, 3, 0xe9]);
    let silence = timeout(Duration::from_millis(50), client.read_u8()).await;
    assert!(silence.is_err(), "the frame isn't over");
    backend.write_all(b"i").await.expect("a write");
    let mut rest = [0; 5];
    client.read_exact(&mut rest).await.expect("the rest");
    assert_eq!(rest, [b'i', 0x88, 2, 3, 0xe9]);
    drop((client, backend));
    let done = timeout(Duration::from_secs(1), carrying).await;
    assert!(done.expect("at once").expect("no panic").is_ok());
  }

  #[tokio::test]
  async fn ends_a_silent_one() {
    let (_client, inner) = duplex(10);
    let (_backend, other) = duplex(10);
    let (_sender, stop) = watch::channel(false);
    let carrying = carry_websocket(inner, other, Duration::from_millis(20), stop);
    assert!(carrying.await.is_err());
  }

  #[test]
  fn says_yes_with_the_key_of_the_standard() {
    let mut headers = HeaderMap::new();
    let key = HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ==");
    headers.insert(header::SEC_WEBSOCKET_KEY, key);
    assert!(open_websocket(Asked::Http1, &headers, "mqtt").is_none());
    let protocols = HeaderValue::from_static("mqttv3.1, mqtt");
    headers.insert(header::SEC_WEBSOCKET_PROTOCOL, protocols);
    let yes = open_websocket(Asked::Http1, &headers, "mqtt").expect("a yes");
    let accept = yes.headers().get(header::SEC_WEBSOCKET_ACCEPT);
    let wanted = HeaderValue::from_static("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert_eq!(accept, Some(&wanted));
    let other = open_websocket(Asked::Http2, &headers, "mqtt").expect("a yes");
    assert_eq!(other.status(), StatusCode::OK);
  }
}
