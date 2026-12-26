//! One health check: a connection, and a request if the config describes one.

use std::net::SocketAddr;
use std::pin::pin;

use bytes::{BufMut, Bytes, BytesMut};
use http::uri::Authority;
use http::{HeaderValue, Request, Response, header};
use http_body_util::{BodyExt, Empty, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use limentin_config::{Health, HealthRequest};
use tokio::time::timeout;

use crate::dial::{Dial, Purpose, Wire};

/// Far more than an answer about health needs.
const LARGEST_ANSWER: usize = 4096;

pub async fn check(
  dial: &Dial,
  address: SocketAddr,
  host: &Authority,
  health: &Health,
) -> Result<(), String> {
  let check = async {
    let wire = dial
      .connect(address, host.host(), &[], Purpose::Requests)
      .await
      .map_err(|error| format!("can't connect: {error}"))?;
    match (&health.http, &health.grpc) {
      (Some(request), _) => ask(dial, wire, host, request).await,
      (None, Some(service)) => ask_grpc(dial, wire, host, service).await,
      (None, None) => Ok(()),
    }
  };
  timeout(health.timeout, check)
    .await
    .unwrap_or_else(|_| Err(format!("no answer in {} s", health.timeout.as_secs())))
}

fn broken(error: impl std::fmt::Display) -> String {
  format!("the check failed: {error}")
}

async fn ask(
  dial: &Dial,
  wire: Wire,
  host: &Authority,
  wanted: &HealthRequest,
) -> Result<(), String> {
  let host = match &wanted.host {
    Some(host) => host.clone(),
    None => HeaderValue::from_str(host.as_str()).map_err(broken)?,
  };
  let request = Request::get(wanted.path.as_str())
    .header(header::USER_AGENT, "limentin-health-check")
    .body(Empty::<Bytes>::new())
    .map_err(broken)?;
  let answer = if wire.http2 {
    let (mut request, body) = request.into_parts();
    let host = host.to_str().map_err(broken)?;
    request.uri = format!("{}://{host}{}", scheme(dial), wanted.path)
      .parse()
      .map_err(broken)?;
    send_http2(wire, Request::from_parts(request, body)).await?
  } else {
    let mut request = request;
    request.headers_mut().insert(header::HOST, host);
    request
      .headers_mut()
      .insert(header::CONNECTION, HeaderValue::from_static("close"));
    let (mut sender, connection) = http1::handshake(TokioIo::new(wire.stream))
      .await
      .map_err(broken)?;
    let mut answer = pin!(sender.send_request(request));
    let answer = tokio::select! {
      answer = &mut answer => answer,
      // The connection may be over because the answer is there.
      _ = connection => answer.await,
    };
    answer.map_err(broken)?
  };
  let status = answer.status().as_u16();
  let (from, to) = wanted.statuses;
  if (from..=to).contains(&status) {
    Ok(())
  } else {
    Err(format!("status {status}"))
  }
}

fn scheme(dial: &Dial) -> &'static str {
  if dial.tls.is_some() { "https" } else { "http" }
}

async fn send_http2<B>(wire: Wire, request: Request<B>) -> Result<Response<Incoming>, String>
where
  B: http_body::Body<Data = Bytes, Error = std::convert::Infallible> + Send + Unpin + 'static,
{
  let (mut sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(wire.stream))
    .await
    .map_err(broken)?;
  // It ends together with the sender and the answer.
  tokio::spawn(connection);
  sender.send_request(request).await.map_err(broken)
}

/// Calls `grpc.health.v1.Health/Check`.
/// <https://github.com/grpc/grpc/blob/master/doc/health-checking.md>
async fn ask_grpc(dial: &Dial, wire: Wire, host: &Authority, service: &str) -> Result<(), String> {
  if !wire.http2 {
    return Err("the server has no HTTP/2, which gRPC needs".to_owned());
  }
  let request = Request::post(format!(
    "{}://{host}/grpc.health.v1.Health/Check",
    scheme(dial)
  ))
  .header(header::CONTENT_TYPE, "application/grpc")
  .header(header::TE, "trailers")
  .header(header::USER_AGENT, "limentin-health-check")
  .body(Full::new(question(service)))
  .map_err(broken)?;
  let (head, body) = send_http2(wire, request).await?.into_parts();
  let body = Limited::new(body, LARGEST_ANSWER)
    .collect()
    .await
    .map_err(broken)?;
  // An error without a message comes in the head.
  let status = body
    .trailers()
    .and_then(|trailers| trailers.get("grpc-status"))
    .or(head.headers.get("grpc-status"));
  match status.map(HeaderValue::as_bytes) {
    Some(b"0") => {}
    Some(code) => return Err(format!("gRPC status {}", String::from_utf8_lossy(code))),
    None => return Err(format!("no gRPC answer, status {}", head.status.as_u16())),
  }
  if is_serving(&body.to_bytes()) {
    Ok(())
  } else {
    Err("the service says that it is not serving".to_owned())
  }
}

/// A gRPC message with one text in field 1.
fn question(service: &str) -> Bytes {
  let mut message = BytesMut::new();
  // The config refuses names that don't fit in one byte of length.
  if let Ok(length @ 1..) = u8::try_from(service.len()) {
    message.put_slice(&[0x0a, length]);
    message.put_slice(service.as_bytes());
  }
  let mut framed = BytesMut::new();
  framed.put_u8(0);
  framed.put_u32(u32::try_from(message.len()).unwrap_or(0));
  framed.put_slice(&message);
  framed.freeze()
}

/// Whether field 1 of the answer is 1, which means `SERVING`.
fn is_serving(framed: &[u8]) -> bool {
  framed == [0, 0, 0, 0, 2, 0x08, 1]
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  use super::*;

  async fn server(answer: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let mut buffer = [0; 1024];
        let _ = stream.read(&mut buffer).await;
        let _ = stream.write_all(answer.as_bytes()).await;
      }
    });
    address
  }

  async fn result(address: SocketAddr, http: bool) -> Result<(), String> {
    let health = Health {
      http: http.then(|| HealthRequest {
        path: "/up".parse().expect("a path"),
        host: None,
        statuses: (200, 299),
      }),
      grpc: None,
      interval: Duration::from_secs(1),
      timeout: Duration::from_millis(500),
      rise: 1,
      fall: 1,
    };
    let dial = Dial {
      tls: None,
      http2: false,
      timeout: Duration::from_secs(1),
    };
    check(&dial, address, &"app:80".parse().expect("a host"), &health).await
  }

  #[tokio::test]
  async fn a_good_status_is_good_and_another_one_is_not() {
    let good = server("HTTP/1.1 204 No Content\r\n\r\n").await;
    assert_eq!(result(good, true).await, Ok(()));
    let bad = server("HTTP/1.1 500 Oh\r\ncontent-length: 0\r\n\r\n").await;
    assert_eq!(result(bad, true).await, Err("status 500".to_owned()));
    assert_eq!(result(bad, false).await, Ok(()), "a connection is enough");
  }

  #[tokio::test]
  async fn nonsense_silence_and_a_closed_port_are_bad() {
    assert!(
      result(server("nonsense\r\n\r\n").await, true)
        .await
        .is_err()
    );
    assert!(result(server("").await, true).await.is_err());
    let closed = {
      let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
      listener.local_addr().expect("an address")
    };
    let error = result(closed, false).await.expect_err("nobody is there");
    assert!(error.starts_with("can't connect"), "{error}");
  }

  #[test]
  fn writes_and_reads_the_messages_of_grpc() {
    assert_eq!(&question("")[..], [0, 0, 0, 0, 0]);
    assert_eq!(&question("ab")[..], [0, 0, 0, 0, 4, 0x0a, 2, b'a', b'b']);
    assert!(is_serving(&[0, 0, 0, 0, 2, 8, 1]));
    for other in [[0, 0, 0, 0, 2, 8, 2].as_slice(), &[0, 0, 0, 0, 0], &[]] {
      assert!(!is_serving(other), "{other:?}");
    }
  }
}
