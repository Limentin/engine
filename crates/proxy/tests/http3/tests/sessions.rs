use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use http::{Method, StatusCode};
use limentin_config::Config;
use limentin_proxy::Gateway;
use quinn::{ReadError, VarInt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

use super::raw::{self, CLOSE, DRAIN, End, ask, is_yes, server};
use super::tools::*;

/// How a gateway for sessions is set up.
struct Setup<'a> {
  servers: &'a [SocketAddr],
  /// What the route says about sessions.
  sessions: &'a str,
  more: &'a str,
}

impl Setup<'_> {
  fn config(&self, files: &Files, address: SocketAddr) -> String {
    let servers: Vec<_> = self
      .servers
      .iter()
      .map(|one| format!("\"{one}\""))
      .collect();
    let pool = format!(
      r#"
      servers = [{}]
      http3 = "only"
      balance = "hash"
      hash = "path"
      tls = {{ name = "shop.test", authorities = "DIR/authority.pem" }}
      "#,
      servers.join(", ")
    );
    let route = format!("path = \"/\", webtransport = {}", self.sessions);
    let text = files.config(address, &pool, self.more, "", "");
    text.replace("path = \"/\"", &route)
  }

  async fn start(&self, files: &Files) -> (Arc<Gateway>, SocketAddr) {
    let any = "127.0.0.1:0".parse().expect("an address");
    let config = Config::parse(&self.config(files, any)).expect("a config");
    let gateway = Gateway::start(config).await.expect("a gateway");
    let address = gateway.addresses().await[0];
    (gateway, address)
  }
}

async fn connect(files: &Files, address: SocketAddr) -> quinn::Connection {
  let client = files.client();
  let connecting = client.endpoint.connect(address, "shop.test");
  connecting
    .expect("a connection")
    .await
    .expect("a handshake")
}

async fn next(sessions: &mut mpsc::Receiver<End>) -> End {
  let next = timeout(SOON, sessions.recv()).await;
  next.expect("a session in time").expect("a session")
}

/// Both ends of one session through a gateway.
async fn session(
  address: SocketAddr,
  files: &Files,
  sessions: &mut mpsc::Receiver<End>,
) -> (End, End) {
  let quic = connect(files, address).await;
  let (client, head) = ask(&quic, "/room?a=1").await;
  assert!(is_yes(&head), "{head:?}");
  (client, next(sessions).await)
}

#[tokio::test]
async fn streams_and_datagrams_go_both_ways() {
  let files = Files::new("session");
  let (server, mut sessions) = server(&files, true);
  let log = files.0.join("log");
  let more = format!(
    "{METRICS}\n[[access_logs]]\nfile = \"{}\"\nline = \"${{method}} ${{version}} ${{status}} \
     ${{session.streams}} ${{session.datagrams}} ${{session.end}} ${{bytes_sent}} \
     ${{bytes_received}} ${{finished}}\"",
    log.display()
  );
  let setup = Setup {
    servers: &[server],
    sessions: "true",
    more: &more,
  };
  let (gateway, address) = setup.start(&files).await;
  let (mut client, mut server) = session(address, &files, &mut sessions).await;
  wait_for(&gateway, "limentin_webtransport_sessions_active 1").await;

  for (one, other) in [(&client, &server), (&server, &client)] {
    let (mut send, mut receive) = one.open_both().await;
    send.write_all(b"ask").await.expect("a write");
    send.finish().expect("an end");
    let (mut back, mut asked) = other.accept_both().await;
    assert_eq!(asked.read_to_end(9).await.expect("an end"), b"ask");
    let long = vec![7; 300_000];
    let write = async {
      back.write_all(&long).await.expect("a write");
      back.finish().expect("an end");
    };
    let (answer, ()) = tokio::join!(receive.read_to_end(400_000), write);
    assert!(answer.expect("an end") == long);

    let mut send = one.open_one().await;
    send.write_all(b"news").await.expect("a write");
    send.finish().expect("an end");
    let mut receive = other.accept_one().await;
    assert_eq!(receive.read_to_end(9).await.expect("an end"), b"news");

    one.send_datagram(b"ping");
    assert_eq!(other.datagram().await, b"ping");

    // The reasons of an application get through.
    let (mut send, mut receive) = one.open_both().await;
    send.write_all(b"x").await.expect("a write");
    let (mut back, mut asked) = other.accept_both().await;
    let code = VarInt::from_u64(0x52e4_a40f_a8db + 5).expect("a number");
    send.reset(code).expect("open");
    let error = asked.read_to_end(9).await.expect_err("a reset");
    let expected = ReadError::Reset(code);
    assert_eq!(error, quinn::ReadToEndError::Read(expected));
    receive.stop(code).expect("open");
    let stopped = timeout(SOON, back.stopped()).await.expect("in time");
    assert_eq!(stopped.expect("a connection"), Some(code));
    let _ = back.reset(code);
  }

  // How far one may send is a matter between neighbours, and the rest gets through.
  client.say(0x190b_4d3d, &[9]).await;
  client.say(CLOSE, &[0, 0, 0, 7, b'b', b'y', b'e']).await;
  client.send.finish().expect("open");
  assert_eq!(
    server.hear().await,
    Some((CLOSE, b"\0\0\0\x07bye".to_vec()))
  );
  assert_eq!(server.hear().await, None);
  let _ = server.send.finish();
  assert_eq!(client.hear().await, None);
  wait_for(&gateway, "limentin_webtransport_sessions_active 0").await;
  wait_for(&gateway, "limentin_webtransport_sessions_total 1").await;
  wait_for(&gateway, "limentin_webtransport_streams_total 6").await;
  gateway.stop().await;
  let line = std::fs::read_to_string(log).expect("a log");
  assert_eq!(line, "CONNECT 3 200 6 2 client 300012 300012 yes\n");
}

#[tokio::test]
async fn a_session_outlives_a_reload_and_gets_a_goodbye_at_the_end() {
  let files = Files::new("session-reload");
  let (server, mut sessions) = server(&files, true);
  let mut setup = Setup {
    servers: &[server],
    sessions: "true",
    more: "limits = { shutdown_timeout_seconds = 2 }",
  };
  let (gateway, address) = setup.start(&files).await;
  let (mut client, mut server) = session(address, &files, &mut sessions).await;
  setup.sessions = "false";
  let any = "127.0.0.1:0".parse().expect("an address");
  let config = Config::parse(&setup.config(&files, any)).expect("a config");
  gateway.apply(config).await.expect("a reload");
  client.send_datagram(b"still there?");
  assert_eq!(server.datagram().await, b"still there?");
  let (other, head) = ask(&client.quic, "/").await;
  assert!(!is_yes(&head), "the route takes no more");
  drop(other);

  let start = Instant::now();
  let stop = tokio::spawn(async move { gateway.stop().await });
  assert_eq!(server.hear().await, Some((DRAIN, Vec::new())));
  assert_eq!(client.hear().await, Some((DRAIN, Vec::new())));
  // Both have some time to finish what they do.
  server.send_datagram(b"the last word");
  assert_eq!(client.datagram().await, b"the last word");
  let words = b"\0\0\0\0the gateway is going away".to_vec();
  assert_eq!(client.hear().await, Some((CLOSE, words.clone())));
  assert_eq!(server.hear().await, Some((CLOSE, words)));
  assert_eq!(client.hear().await, None);
  assert!(start.elapsed() >= Duration::from_millis(600));
  let _ = (client.send.finish(), server.send.finish());
  timeout(SOON, stop).await.expect("in time").expect("a stop");
}

#[tokio::test]
async fn a_session_keeps_its_limits() {
  let files = Files::new("session-limits");
  let (server, mut sessions) = server(&files, true);
  let limits = "{ streams = 2, datagrams_per_second = 3, idle_seconds = 1 }";
  let setup = Setup {
    servers: &[server],
    sessions: limits,
    more: METRICS,
  };
  let (gateway, address) = setup.start(&files).await;
  let (mut client, server) = session(address, &files, &mut sessions).await;
  let mut open = Vec::new();
  for _ in 0..2 {
    let (mut send, receive) = client.open_both().await;
    send.write_all(b"x").await.expect("a write");
    open.push((send, receive, server.accept_both().await));
  }
  let (send, mut receive) = client.open_both().await;
  let refused = timeout(SOON, receive.read_to_end(9))
    .await
    .expect("in time");
  assert!(refused.is_err(), "one too many");
  drop(send);
  for _ in 0..10 {
    client.send_datagram(b"x");
  }
  wait_for(&gateway, "limentin_webtransport_datagrams_total 3").await;
  wait_for(&gateway, "limentin_webtransport_datagrams_lost_total 7").await;
  wait_for(&gateway, "limentin_webtransport_streams_refused_total 1").await;
  let (kind, words) = client.hear().await.expect("a message");
  assert_eq!(kind, CLOSE);
  assert!(words.ends_with(b"nothing happened for too long"));
}

#[tokio::test]
async fn a_lost_side_ends_the_session_of_the_other() {
  let files = Files::new("session-lost");
  let (server, mut sessions) = server(&files, true);
  let setup = Setup {
    servers: &[server],
    sessions: "true",
    more: METRICS,
  };
  let (gateway, address) = setup.start(&files).await;
  let (mut client, server) = session(address, &files, &mut sessions).await;
  server.quic.close(VarInt::from_u32(1), b"");
  assert_eq!(client.hear().await, None);
  let (client, server) = session(address, &files, &mut sessions).await;
  client.quic.close(VarInt::from_u32(1), b"");
  timeout(SOON, server.quic.closed()).await.expect("in time");
  wait_for(&gateway, "limentin_webtransport_sessions_active 0").await;
}

#[tokio::test]
async fn sessions_with_the_same_key_meet_at_one_server() {
  let files = Files::new("session-sticky");
  let (one, mut at_one) = server(&files, true);
  let (other, mut at_other) = server(&files, true);
  let setup = Setup {
    servers: &[one, other],
    sessions: "true",
    more: "",
  };
  let (_gateway, address) = setup.start(&files).await;
  let mut counts = Vec::new();
  for room in ["/room1", "/room2", "/room3", "/room4", "/room5"] {
    let mut all = Vec::new();
    for _ in 0..3 {
      let quic = connect(&files, address).await;
      let (client, head) = ask(&quic, room).await;
      assert!(is_yes(&head));
      all.push(client);
    }
    let mut count = 0;
    for _ in 0..3 {
      tokio::select! {
        Some(_) = at_one.recv() => count += 1,
        Some(_) = at_other.recv() => {}
      }
    }
    counts.push(count);
  }
  assert!(
    counts.iter().all(|count| [0, 3].contains(count)),
    "{counts:?}"
  );
}

#[tokio::test]
async fn a_no_of_the_server_reaches_the_client() {
  let files = Files::new("session-no");
  let (server, _sessions) = server(&files, false);
  let setup = Setup {
    servers: &[server],
    sessions: "true",
    more: "",
  };
  let (_gateway, address) = setup.start(&files).await;
  let quic = connect(&files, address).await;
  let (_, head) = ask(&quic, "/").await;
  assert!(!is_yes(&head));
  // Where nobody asked for sessions, the connection doesn't offer them, and a request is broken.
  let (_gateway, address) = files.gateway("", "", "").await;
  let quic = connect(&files, address).await;
  let control = raw::number(0);
  let mut stream = quic.accept_uni().await.expect("a stream");
  let mut start = vec![0; 40];
  let count = stream.read(&mut start).await.expect("bytes").unwrap_or(0);
  assert!(start.starts_with(&control));
  let offer = [raw::number(0x2b60_3742), raw::number(1)].concat();
  let offers = start[..count].windows(5).any(|five| five == offer);
  assert!(!offers);
}

/// Says yes to every WebSocket and sends everything back.
async fn echo() -> SocketAddr {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
  let address = listener.local_addr().expect("an address");
  tokio::spawn(async move {
    while let Ok((mut stream, _)) = listener.accept().await {
      tokio::spawn(async move {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
          head.push(stream.read_u8().await.expect("a byte"));
        }
        let head = String::from_utf8_lossy(&head).to_lowercase();
        assert!(head.contains("upgrade: websocket"), "{head}");
        let yes = "HTTP/1.1 101 Yes\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";
        stream.write_all(yes.as_bytes()).await.expect("a write");
        let (mut from, mut to) = stream.split();
        let _ = tokio::io::copy(&mut from, &mut to).await;
      });
    }
  });
  address
}

#[tokio::test]
async fn a_websocket_can_come_over_http3() {
  let files = Files::new("websocket");
  let pool = format!("servers = [\"{}\"]", echo().await);
  let (gateway, address) = files.gateway_to(&pool, METRICS, "", "").await;
  let mut open = files.client().open(address).await.expect("a connection");
  let mut request = get("/chat");
  *request.method_mut() = Method::CONNECT;
  let protocol = h3::ext::Protocol::WEBSOCKET;
  request.extensions_mut().insert(protocol);
  let mut stream = open.http.send_request(request).await.expect("a request");
  let answer = stream.recv_response().await.expect("an answer");
  assert_eq!(answer.status(), StatusCode::OK);
  let hello = Bytes::from_static(&[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']);
  stream.send_data(hello.clone()).await.expect("a write");
  let mut back = Vec::new();
  while back.len() < hello.len() {
    let mut piece = stream.recv_data().await.expect("no error").expect("data");
    back.extend_from_slice(&piece.copy_to_bytes(piece.remaining()));
  }
  assert_eq!(back, hello);
  sleep(Duration::from_millis(50)).await;
  let stop = tokio::spawn(async move { gateway.stop().await });
  let mut bye = stream.recv_data().await.expect("no error").expect("data");
  assert_eq!(bye.copy_to_bytes(bye.remaining())[..], [0x88, 2, 3, 0xe9]);
  let _ = stream.finish().await;
  timeout(SOON, stop).await.expect("in time").expect("a stop");
}
