//! One health check: a connection, and a request if the config describes one.

use std::path::Path;
use std::pin::pin;
use std::process::Stdio;

use bytes::{BufMut, Bytes, BytesMut};
use http::uri::Authority;
use http::{HeaderValue, Request, Response, header};
use http_body_util::{BodyExt, Empty, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use limentin_base::Place;
use limentin_config::{Check, Health, HealthRequest, Protocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::timeout;

use crate::dial::{Asked, Dial, NoAnswer, Purpose, To, Wire};
use crate::dns;

/// Far more than an answer about health needs.
const LARGEST_ANSWER: usize = 4096;

/// Whether an answer has everything.
type IsEnough<'a> = &'a (dyn Fn(&[u8]) -> bool + Sync);

pub async fn check(
  dial: &Dial,
  address: Place,
  host: &Authority,
  health: &Health,
) -> Result<(), String> {
  let check = async {
    let connect = async |purpose| {
      let to = To {
        address,
        host: host.host(),
        first: &[],
        purpose,
        client: None,
      };
      let wire = dial.connect(to).await;
      wire.map_err(|error| format!("can't connect: {error}"))
    };
    let talk = async |protocol, question: &[u8], is_enough: IsEnough| match protocol {
      Protocol::Tcp => talk_tcp(connect(Purpose::Stream(None)).await?, question, is_enough).await,
      Protocol::Udp => talk_udp(dial, address, question, is_enough).await,
    };
    match &health.check {
      Check::Connect => connect(Purpose::Stream(None)).await.map(drop),
      Check::Http(wanted) => {
        let (head, body) = question_to(dial, host, wanted)?.into_parts();
        let otherwise = ask_otherwise(dial, address, host, Request::from_parts(head.clone(), body));
        let status = match otherwise.await? {
          Some(answer) => answer.head.status.as_u16(),
          None => {
            let request = Request::from_parts(head, Empty::new());
            ask(connect(Purpose::Requests).await?, request).await?
          }
        };
        let (from, to) = wanted.statuses;
        if (from..=to).contains(&status) {
          Ok(())
        } else {
          Err(format!("status {status}"))
        }
      }
      Check::Grpc(service) => {
        let request = question_of_grpc(dial, host, service)?;
        let answer = match ask_otherwise(dial, address, host, request.clone()).await? {
          Some(answer) => answer,
          None => ask_grpc(connect(Purpose::Requests).await?, request).await?,
        };
        is_well(&answer)
      }
      Check::Say {
        protocol,
        send,
        expect,
      } => {
        let is_enough = |answer: &[u8]| {
          !answer.is_empty()
            && (expect.is_empty() || answer.windows(expect.len()).any(|part| part == expect))
        };
        talk(*protocol, send, &is_enough).await.map(drop)
      }
      Check::Dns { protocol, name } => {
        let id = fastrand::u16(..);
        let question = dns::question(id, name, *protocol);
        let is_enough = |answer: &[u8]| dns::status(id, answer, *protocol).is_some();
        let answer = talk(*protocol, &question, &is_enough).await?;
        match dns::status(id, &answer, *protocol) {
          Some(0) => Ok(()),
          status => Err(format!("DNS status {}", status.unwrap_or_default())),
        }
      }
      Check::Mqtt => ask_broker(connect(Purpose::Stream(None)).await?).await,
      Check::Command(command) => run(command, address).await,
    }
  };
  timeout(health.timeout, check)
    .await
    .unwrap_or_else(|_| Err(format!("no answer in {} s", health.timeout.as_secs())))
}

/// Reads until the answer has everything.
async fn talk_tcp(
  mut wire: Wire,
  question: &[u8],
  is_enough: IsEnough<'_>,
) -> Result<Vec<u8>, String> {
  wire.stream.write_all(question).await.map_err(broken)?;
  let mut answer = Vec::new();
  while answer.len() < LARGEST_ANSWER {
    let mut more = [0; 1024];
    let count = wire.stream.read(&mut more).await.map_err(broken)?;
    answer.extend(more.get(..count).unwrap_or_default());
    if is_enough(&answer) {
      return Ok(answer);
    }
    if count == 0 {
      break;
    }
  }
  Err("it answered something else".to_owned())
}

async fn talk_udp(
  dial: &Dial,
  address: Place,
  question: &[u8],
  is_enough: IsEnough<'_>,
) -> Result<Vec<u8>, String> {
  let socket = dial.open_udp(address, None).map_err(broken)?;
  socket.send(question).await.map_err(broken)?;
  let mut answer = vec![0; LARGEST_ANSWER];
  let count = socket.recv(&mut answer).await.map_err(broken)?;
  answer.truncate(count);
  if is_enough(&answer) {
    Ok(answer)
  } else {
    Err("it answered something else".to_owned())
  }
}

/// Comes as a device with a name of its own, and leaves again.
/// <https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html#_Toc398718028>
async fn ask_broker(mut wire: Wire) -> Result<(), String> {
  let name = format!("check-{:016x}", fastrand::u64(..));
  let length = u8::try_from(name.len()).unwrap_or(0);
  let mut question = BytesMut::new();
  question.put_slice(&[0x10, 12 + length, 0, 4]);
  question.put_slice(b"MQTT");
  // Version 3.1.1, nothing to keep, and ten seconds without a word.
  question.put_slice(&[4, 2, 0, 10, 0, length]);
  question.put_slice(name.as_bytes());
  wire.stream.write_all(&question).await.map_err(broken)?;
  let mut answer = [0; 4];
  wire.stream.read_exact(&mut answer).await.map_err(broken)?;
  match answer {
    [0x20, 2, _, 0] => {
      let _ = wire.stream.write_all(&[0xe0, 0]).await;
      Ok(())
    }
    // It wants to know who asks, and that is enough to know about it.
    [0x20, 2, _, 4 | 5] => Ok(()),
    [0x20, 2, _, code] => Err(format!("the broker says no with code {code}")),
    _ => Err("it doesn't speak MQTT".to_owned()),
  }
}

/// It is killed when it takes too long.
async fn run(command: &Path, address: Place) -> Result<(), String> {
  let about = match address {
    Place::Ip(address) => vec![address.ip().to_string(), address.port().to_string()],
    Place::Unix(socket) => vec![socket.to_string()],
  };
  let ended = Command::new(command)
    .args(about)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .kill_on_drop(true)
    .status()
    .await
    .map_err(|error| format!("{}: {error}", command.display()))?;
  if ended.success() {
    Ok(())
  } else {
    Err(format!("{}: {ended}", command.display()))
  }
}

fn broken(error: impl std::fmt::Display) -> String {
  format!("the check failed: {error}")
}

/// Asks over HTTP/3 or `FastCGI` if the pool has it. `None`: it has to be HTTP over TCP.
async fn ask_otherwise(
  dial: &Dial,
  address: Place,
  host: &Authority,
  request: Request<Bytes>,
) -> Result<Option<Asked>, String> {
  let Some(other) = &dial.other else {
    return Ok(None);
  };
  match other.asker.ask(address, host.host(), request).await {
    Ok(answer) => Ok(Some(answer)),
    Err(NoAnswer::NoConnection(_)) if !other.is_only_way => Ok(None),
    Err(NoAnswer::NoConnection(reason)) => Err(format!("can't connect: {reason}")),
    Err(NoAnswer::Broken(reason)) => Err(broken(reason)),
  }
}

/// The address is whole, as HTTP/2 and 3 want it.
fn question_to(
  dial: &Dial,
  host: &Authority,
  wanted: &HealthRequest,
) -> Result<Request<Bytes>, String> {
  let host = match &wanted.host {
    Some(host) => host.to_str().map_err(broken)?,
    None => host.as_str(),
  };
  Request::get(format!("{}://{host}{}", scheme(dial), wanted.path))
    .header(header::USER_AGENT, "limentin-health-check")
    .body(Bytes::new())
    .map_err(broken)
}

/// Returns the status.
async fn ask(wire: Wire, mut request: Request<Empty<Bytes>>) -> Result<u16, String> {
  let answer = if wire.http2 {
    send_http2(wire, request).await?
  } else {
    let host = request.uri().authority().map_or("", Authority::as_str);
    let host = HeaderValue::from_str(host).map_err(broken)?;
    let path = request.uri().path_and_query().cloned();
    request.headers_mut().insert(header::HOST, host);
    if let Some(path) = path {
      *request.uri_mut() = path.into();
    }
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
  Ok(answer.status().as_u16())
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
fn question_of_grpc(
  dial: &Dial,
  host: &Authority,
  service: &str,
) -> Result<Request<Bytes>, String> {
  Request::post(format!(
    "{}://{host}/grpc.health.v1.Health/Check",
    scheme(dial)
  ))
  .header(header::CONTENT_TYPE, "application/grpc")
  .header(header::TE, "trailers")
  .header(header::USER_AGENT, "limentin-health-check")
  .body(question(service))
  .map_err(broken)
}

async fn ask_grpc(wire: Wire, request: Request<Bytes>) -> Result<Asked, String> {
  if !wire.http2 {
    return Err("the server has no HTTP/2, which gRPC needs".to_owned());
  }
  let (head, body) = send_http2(wire, request.map(Full::new)).await?.into_parts();
  let body = Limited::new(body, LARGEST_ANSWER)
    .collect()
    .await
    .map_err(broken)?;
  Ok(Asked {
    trailers: body.trailers().cloned(),
    body: body.to_bytes(),
    head,
  })
}

fn is_well(answer: &Asked) -> Result<(), String> {
  // An error without a message comes in the head.
  let trailers = answer.trailers.as_ref();
  let status = trailers
    .and_then(|trailers| trailers.get("grpc-status"))
    .or(answer.head.headers.get("grpc-status"));
  match status.map(HeaderValue::as_bytes) {
    Some(b"0") => {}
    Some(code) => return Err(format!("gRPC status {}", String::from_utf8_lossy(code))),
    None => {
      return Err(format!(
        "no gRPC answer, status {}",
        answer.head.status.as_u16()
      ));
    }
  }
  if is_serving(&answer.body) {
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

  use tokio::net::TcpListener;

  use limentin_config::Source;
  use tokio::net::UdpSocket;

  use std::net::SocketAddr;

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
    let kind = if http {
      Check::Http(HealthRequest {
        path: "/up".parse().expect("a path"),
        host: None,
        statuses: (200, 299),
      })
    } else {
      Check::Connect
    };
    result_of(address, kind).await
  }

  async fn result_of(address: SocketAddr, kind: Check) -> Result<(), String> {
    let health = Health {
      check: kind,
      interval: Duration::from_secs(1),
      timeout: Duration::from_millis(500),
      rise: 1,
      fall: 1,
    };
    let dial = Dial {
      other: None,
      tls: None,
      http2: false,
      timeout: Duration::from_secs(1),
      keep: limentin_config::Keep::default(),
      source: Source::System,
    };
    check(
      &dial,
      address.into(),
      &"app:80".parse().expect("a host"),
      &health,
    )
    .await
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

  #[tokio::test]
  async fn a_broker_that_wants_a_password_is_up_and_a_full_one_is_not() {
    for good in ["\x20\x02\0\0", "\x20\x02\0\x05"] {
      let checked = result_of(server(good).await, Check::Mqtt).await;
      assert_eq!(checked, Ok(()), "{good:?}");
    }
    for bad in ["\x20\x02\0\x03", "HTTP/1.1 400", "\x20\x02", ""] {
      let checked = result_of(server(bad).await, Check::Mqtt).await;
      assert!(checked.is_err(), "{bad:?}");
    }
  }

  fn say(protocol: Protocol, expect: &str) -> Check {
    Check::Say {
      protocol,
      send: b"PING".to_vec(),
      expect: expect.as_bytes().to_vec(),
    }
  }

  #[tokio::test]
  async fn asks_in_any_words_over_tcp_and_udp() {
    let tcp = server("+PONG").await;
    assert_eq!(result_of(tcp, say(Protocol::Tcp, "PONG")).await, Ok(()));
    assert_eq!(result_of(tcp, say(Protocol::Tcp, "")).await, Ok(()));
    let error = result_of(tcp, say(Protocol::Tcp, "OK")).await;
    assert_eq!(error, Err("it answered something else".to_owned()));

    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
    let udp = socket.local_addr().expect("an address");
    let echo = tokio::spawn(async move {
      let mut buffer = [0; 64];
      while let Ok((count, from)) = socket.recv_from(&mut buffer).await {
        let _ = socket.send_to(&buffer[..count], from).await;
      }
    });
    assert_eq!(result_of(udp, say(Protocol::Udp, "PING")).await, Ok(()));
    assert!(result_of(udp, say(Protocol::Udp, "PONG")).await.is_err());
    echo.abort();
    let _ = echo.await;
    // Nobody is there any more, and the system says so.
    assert!(result_of(udp, say(Protocol::Udp, "PING")).await.is_err());
  }

  #[tokio::test]
  async fn a_command_decides_by_how_it_ends() {
    let address: SocketAddr = "127.0.0.1:7".parse().expect("an address");
    let command = |path: &str| Check::Command(path.into());
    let good = result_of(address, command("/usr/bin/true")).await;
    assert_eq!(good, Ok(()));
    assert!(result_of(address, command("/usr/bin/false")).await.is_err());
    let missing = result_of(address, command("/no/such/program")).await;
    assert!(missing.is_err_and(|error| error.starts_with("/no/such/program")));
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
