//! One health check: a connection, and a request if the config describes one.

use std::net::SocketAddr;
use std::pin::pin;

use bytes::Bytes;
use http::uri::Authority;
use http::{HeaderValue, Request, header};
use http_body_util::Empty;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use limentin_config::{Health, HealthRequest};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub async fn check(address: SocketAddr, host: &Authority, health: &Health) -> Result<(), String> {
  let check = async {
    let stream = TcpStream::connect(address)
      .await
      .map_err(|error| format!("can't connect: {error}"))?;
    match &health.http {
      Some(request) => ask(stream, host, request).await,
      None => Ok(()),
    }
  };
  timeout(health.timeout, check)
    .await
    .unwrap_or_else(|_| Err(format!("no answer in {} s", health.timeout.as_secs())))
}

async fn ask(stream: TcpStream, host: &Authority, wanted: &HealthRequest) -> Result<(), String> {
  let broken = |error: hyper::Error| format!("the check failed: {error}");
  let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
    .await
    .map_err(broken)?;
  let host = match &wanted.host {
    Some(host) => host.clone(),
    None => HeaderValue::from_str(host.as_str()).map_err(|error| error.to_string())?,
  };
  let request = Request::get(wanted.path.as_str())
    .header(header::HOST, host)
    .header(header::USER_AGENT, "limentin-health-check")
    .header(header::CONNECTION, "close")
    .body(Empty::<Bytes>::new())
    .map_err(|error| error.to_string())?;
  let mut answer = pin!(sender.send_request(request));
  let answer = tokio::select! {
    answer = &mut answer => answer,
    // The connection may be over because the answer is there.
    _ = connection => answer.await,
  };
  let answer = answer.map_err(broken)?;
  let status = answer.status().as_u16();
  let (from, to) = wanted.statuses;
  if (from..=to).contains(&status) {
    Ok(())
  } else {
    Err(format!("status {status}"))
  }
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
      interval: Duration::from_secs(1),
      timeout: Duration::from_millis(500),
      rise: 1,
      fall: 1,
    };
    check(address, &"app:80".parse().expect("a host"), &health).await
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
}
