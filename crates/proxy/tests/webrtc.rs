//! Calls through a real gateway. The media servers here only say what a real one would.
#![cfg(test)]

mod tests {
  use std::fs;
  use std::net::SocketAddr;
  use std::path::{Path, PathBuf};
  use std::sync::Arc;
  use std::time::Duration;

  use aws_lc_rs::hmac;
  use limentin_base::Name;
  use limentin_config::Config;
  use limentin_proxy::{
    Before, Elsewhere, Gateway, Moved, Others, Said, Sockets, Waiting, WebRtcStatus,
  };
  use serde_json::{Value, json};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream, UdpSocket};
  use tokio::time::{sleep, timeout};

  const SOON: Duration = Duration::from_secs(5);
  const PASSWORD: &str = "the-password-of-the-server";
  const OFFER: &str = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n\
                       a=ice-ufrag:cli\r\na=ice-pwd:of-the-client\r\n\
                       a=candidate:1 1 udp 9 192.168.7.7 5000 typ host\r\n";

  /// A media server: it takes calls over HTTP, and sends every packet back with its name.
  #[derive(Clone)]
  struct Server {
    http: SocketAddr,
    media: SocketAddr,
    name: &'static str,
  }

  impl Server {
    async fn start(name: &'static str) -> Self {
      let http = TcpListener::bind("127.0.0.1:0").await.expect("a port");
      let media = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
      let server = Self {
        http: http.local_addr().expect("an address"),
        media: media.local_addr().expect("an address"),
        name,
      };
      tokio::spawn(async move {
        let mut buffer = vec![0; 2000];
        while let Ok((length, from)) = media.recv_from(&mut buffer).await {
          let answer = [
            &buffer[..length],
            name.as_bytes(),
            &from.port().to_be_bytes(),
          ]
          .concat();
          let _ = media.send_to(&answer, from).await;
        }
      });
      let mine = server.clone();
      tokio::spawn(async move {
        while let Ok((stream, _)) = http.accept().await {
          tokio::spawn(mine.clone().serve(stream));
        }
      });
      server
    }

    fn description(&self, call: &str) -> String {
      let port = self.media.port();
      format!(
        "v=0\r\no=- {call} 1 IN IP4 0.0.0.0\r\nm=audio {port} UDP/TLS/RTP/SAVPF 111\r\n\
         a=ice-ufrag:{}{call}\r\na=ice-pwd:{PASSWORD}\r\na=rtpmap:111 opus/48000/2\r\n\
         a=candidate:1 1 udp 9 127.0.0.1 {port} typ host\r\n",
        self.name
      )
    }

    async fn serve(self, mut stream: TcpStream) {
      let (head, body) = read_message(&mut stream).await;
      let first = head.lines().next().unwrap_or_default().to_owned();
      let path = first.split(' ').nth(1).unwrap_or_default().to_owned();
      let call = path.rsplit('/').next().unwrap_or_default();
      if head.contains("sec-websocket-key") {
        return self.talk(stream, &head).await;
      }
      let seen = format!(
        "x-seen: {first}\r\nx-hides: {}\r\n",
        !body.contains("192.168")
      );
      let (status, more, body) = match first.split(' ').next() {
        Some("POST") if head.contains("application/json") => {
          let offer: Value = serde_json::from_str(&body).expect("JSON");
          assert_eq!(offer["type"], "offer");
          let answer = json!({ "type": "answer", "sdp": self.description(call) });
          (
            "200 OK",
            "content-type: application/json\r\n".to_owned(),
            answer.to_string(),
          )
        }
        Some("POST") if call == "nowhere" => {
          let text = "v=0\r\nm=audio 9 X 0\r\n".to_owned();
          (
            "201 Created",
            "content-type: application/sdp\r\n".to_owned(),
            text,
          )
        }
        Some("POST") => {
          let more = format!("content-type: application/sdp\r\nlocation: /calls/{call}\r\n");
          ("201 Created", more, self.description(call))
        }
        Some("PATCH") => {
          let kind = "content-type: application/trickle-ice-sdpfrag\r\n";
          let text = self.description(&format!("{call}-again"));
          ("200 OK", kind.to_owned(), text)
        }
        _ => ("200 OK", String::new(), self.name.to_owned()),
      };
      let length = body.len();
      let answer = format!(
        "HTTP/1.1 {status}\r\n{seen}{more}content-length: {length}\r\nconnection: close\r\n\r\n{body}"
      );
      let _ = stream.write_all(answer.as_bytes()).await;
    }

    /// Each text message asks for a call with this name.
    async fn talk(self, mut stream: TcpStream, head: &str) {
      assert!(
        !head.contains("sec-websocket-extensions"),
        "the gateway has to read it"
      );
      let yes =
        "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n";
      let _ = stream.write_all(yes.as_bytes()).await;
      while let Some(text) = read_frame(&mut stream).await {
        let asked: Value = serde_json::from_str(&text).expect("JSON");
        let hides = !text.contains("192.168");
        let call = asked["call"].as_str().expect("a name");
        // The address comes later, on its own.
        let (sdp, _) = self
          .description(call)
          .split_once("a=candidate")
          .map(|(a, b)| (a.to_owned(), b.to_owned()))
          .expect("one");
        let candidate = format!(
          "candidate:1 1 udp 9 127.0.0.1 {} typ host",
          self.media.port()
        );
        for message in [
          json!({ "answer": sdp, "hides": hides }),
          json!({ "candidate": candidate }),
        ] {
          write_frame(&mut stream, &message.to_string()).await;
        }
      }
    }
  }

  async fn read_message(stream: &mut TcpStream) -> (String, String) {
    let mut bytes = Vec::new();
    loop {
      let text = String::from_utf8_lossy(&bytes).into_owned();
      if let Some((head, body)) = text.split_once("\r\n\r\n") {
        let head = head.to_ascii_lowercase();
        let length = head
          .lines()
          .find_map(|line| line.strip_prefix("content-length: "));
        let length = length.map_or(0, |length| length.parse().expect("a length"));
        if body.len() >= length {
          let first = text.lines().next().unwrap_or_default();
          let rest = head.split_once("\r\n").map_or("", |(_, rest)| rest);
          return (format!("{first}\r\n{rest}"), body.to_owned());
        }
      }
      if stream.read_buf(&mut bytes).await.unwrap_or(0) == 0 {
        return (String::new(), String::new());
      }
    }
  }

  /// Only short messages come here, up to 64 KiB.
  async fn read_frame(stream: &mut TcpStream) -> Option<String> {
    let _ = stream.read_u8().await.ok()?;
    let second = stream.read_u8().await.ok()?;
    let length = match second & 0x7f {
      126 => usize::from(stream.read_u16().await.ok()?),
      short => usize::from(short),
    };
    let mut mask = [0; 4];
    if second & 0x80 != 0 {
      stream.read_exact(&mut mask).await.ok()?;
    }
    let mut text = vec![0; length];
    stream.read_exact(&mut text).await.ok()?;
    let bytes = text.iter_mut().zip(mask.iter().cycle());
    bytes.for_each(|(byte, mask)| *byte ^= mask);
    String::from_utf8(text).ok()
  }

  async fn write_frame(stream: &mut TcpStream, text: &str) {
    let length = u16::try_from(text.len()).expect("a short one");
    let mut frame = vec![0x81, 126];
    frame.extend(length.to_be_bytes());
    frame.extend(text.as_bytes());
    stream.write_all(&frame).await.expect("sent");
  }

  struct Case {
    gateway: Arc<Gateway>,
    http: SocketAddr,
    media: SocketAddr,
    log: PathBuf,
  }

  impl Drop for Case {
    fn drop(&mut self) {
      let _ = fs::remove_file(&self.log);
    }
  }

  fn config(servers: &[&Server], more: &str, log: &Path) -> String {
    let servers = servers.iter().map(|one| format!("\"{}\"", one.http));
    let servers = servers.collect::<Vec<_>>().join(", ");
    format!(
      r#"
      [[virtual_servers]]
      name = "calls"
      listen = "127.0.0.1:0"
      routes = [
        {{ path = "/", pool = "media" }},
        {{ path = "/live", pool = "media", strip_prefix = true, webrtc = "calls" }},
      ]
      [[pools]]
      name = "media"
      servers = [{servers}]
      [[access_logs]]
      file = "{}"
      when = "protocol == 'webrtc'"
      line = "${{call.id}} ${{server}} ${{call.packets}} ${{call.lost}} ${{call.end}} ${{route}}"
      [limits]
      shutdown_timeout_seconds = 1
      [[webrtc]]
      name = "calls"
      listen = "127.0.0.1:0"
      {more}
      "#,
      log.display()
    )
  }

  impl Case {
    async fn start(test: &str, servers: &[&Server], more: &str) -> Self {
      let name = format!("limentin-webrtc-{}-{test}", std::process::id());
      let log = std::env::temp_dir().join(name);
      let config = Config::parse(&config(servers, more, &log)).expect("a config");
      let gateway = Gateway::start(config).await.expect("a gateway");
      Self {
        http: gateway.addresses().await[0],
        media: gateway.webrtc_addresses().await[0],
        gateway,
        log,
      }
    }

    fn status(&self) -> WebRtcStatus {
      self.gateway.status().webrtc.remove(0)
    }

    fn dropped(&self, reason: &str) -> u64 {
      let dropped = self.status().dropped;
      let mut found = dropped.iter().filter(|(why, _)| *why == reason);
      found.next().expect("a reason").1
    }

    async fn ask(&self, method: &str, path: &str, kind: &str, body: &str) -> (u16, String, String) {
      let mut stream = TcpStream::connect(self.http).await.expect("a connection");
      let length = body.len();
      let request = format!(
        "{method} {path} HTTP/1.1\r\nhost: a\r\ncontent-type: {kind}\r\nconnection: close\r\n\
         content-length: {length}\r\n\r\n{body}"
      );
      stream.write_all(request.as_bytes()).await.expect("sent");
      let (head, body) = timeout(SOON, read_message(&mut stream))
        .await
        .expect("an answer");
      let status = head
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok());
      (status.expect("a status"), head, body)
    }

    /// Where the call is now.
    async fn offer(&self, name: &str) -> String {
      let path = format!("/live/{name}");
      let (status, head, body) = self.ask("POST", &path, "application/sdp", OFFER).await;
      assert_eq!(status, 201, "{head}");
      assert!(head.contains("x-hides: true"), "{head}");
      let port = self.media.port();
      let ours = format!("a=candidate:0 1 udp 2130706431 127.0.0.1 {port} typ host\r\n");
      assert!(body.contains(&ours), "{body}");
      assert_eq!(body.matches("a=candidate").count(), 1, "{body}");
      header(&head, "location")
    }
  }

  fn header(head: &str, name: &str) -> String {
    let start = format!("{name}: ");
    let mut lines = head.lines().filter_map(|line| line.strip_prefix(&start));
    lines.next().expect("a header").to_owned()
  }

  /// A connection check of a client, as RFC 8445 has it.
  fn check(server: &str, client: &str, password: &str) -> Vec<u8> {
    let name = format!("{server}:{client}");
    let mut body = vec![0, 6];
    body.extend(
      u16::try_from(name.len())
        .expect("a short one")
        .to_be_bytes(),
    );
    body.extend(name.as_bytes());
    body.resize(body.len().next_multiple_of(4), 0);
    body.extend([0, 0x24, 0, 4, 1, 2, 3, 4]);
    let length = u16::try_from(body.len() + 24).expect("a short one");
    let mut bytes = vec![0, 1];
    bytes.extend(length.to_be_bytes());
    bytes.extend([
      0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ]);
    bytes.extend(body);
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
    let signature = hmac::sign(&key, &bytes);
    bytes.extend([0, 8, 0, 20]);
    bytes.extend(signature.as_ref());
    bytes
  }

  fn media(number: u16) -> Vec<u8> {
    let mut bytes = vec![0x80, 111];
    bytes.extend(number.to_be_bytes());
    bytes.extend((u32::from(number) * 960).to_be_bytes());
    bytes.extend([0, 0, 0, 9]);
    bytes.extend([7; 30]);
    bytes
  }

  struct Client(UdpSocket);

  impl Client {
    async fn new(case: &Case) -> Self {
      let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
      socket.connect(case.media).await.expect("an address");
      Self(socket)
    }

    /// Which server got the packet, and the port that it came from there.
    async fn send(&self, packet: &[u8]) -> Option<(String, u16)> {
      self.0.send(packet).await.expect("sent");
      let mut buffer = [0; 2000];
      let got = timeout(Duration::from_millis(500), self.0.recv(&mut buffer)).await;
      let answer = &buffer[..got.ok()?.ok()?];
      let answer = answer.strip_prefix(packet).expect("the same packet");
      let (name, port) = answer.split_at(answer.len() - 2);
      let port = u16::from_be_bytes(port.try_into().expect("two bytes"));
      Some((String::from_utf8_lossy(name).into_owned(), port))
    }

    async fn reaches(&self, packet: &[u8]) -> Option<String> {
      self.send(packet).await.map(|(name, _)| name)
    }
  }

  #[tokio::test]
  async fn each_call_stays_on_its_server() {
    let (a, b) = (Server::start("a").await, Server::start("b").await);
    let case = Case::start("stay", &[&a, &b], "").await;
    // Both servers give their calls the same names.
    let locations = [case.offer("1").await, case.offer("1").await];
    for (location, name) in locations.iter().zip(["a", "b"]) {
      assert!(
        location.starts_with("/live/calls/1?limentin-call="),
        "{location}"
      );
      let client = Client::new(&case).await;
      let hello = check(&format!("{name}1"), "x", PASSWORD);
      assert_eq!(client.reaches(&hello).await.as_deref(), Some(name));
      for number in 0..5 {
        assert_eq!(client.reaches(&media(number)).await.as_deref(), Some(name));
      }
      // Requests about the call go there too, and never show what led them.
      for _ in 0..3 {
        let (status, head, body) = case.ask("GET", location, "text/plain", "").await;
        assert_eq!((status, &*body), (200, name));
        assert!(head.contains("x-seen: get /calls/1 http/1.1"), "{head}");
      }
    }
    assert_eq!(case.status().calls.len(), 2);
  }

  #[tokio::test]
  async fn only_announced_calls_get_in() {
    let server = Server::start("a").await;
    let case = Case::start("admission", &[&server], "").await;
    let client = Client::new(&case).await;
    let good = check("a1", "x", PASSWORD);
    assert_eq!(client.reaches(&good).await, None, "nobody announced it");
    assert_eq!(case.dropped("unknown"), 1);
    let location = case.offer("1").await;
    assert_eq!(client.reaches(&media(1)).await, None, "no check yet");
    assert_eq!(client.reaches(b"").await, None);
    assert_eq!(client.reaches(&good[..good.len() - 1]).await, None);
    assert_eq!(client.reaches(&check("a1", "x", "guessed")).await, None);
    assert_eq!((case.dropped("no_check"), case.dropped("unsigned")), (3, 1));
    assert_eq!(client.reaches(&good).await.as_deref(), Some("a"));
    assert_eq!(client.reaches(&media(1)).await.as_deref(), Some("a"));
    let stranger = Client::new(&case).await;
    assert_eq!(
      stranger.reaches(&media(1)).await,
      None,
      "its address has no call"
    );

    let (status, ..) = case.ask("DELETE", &location, "text/plain", "").await;
    assert_eq!(status, 200);
    assert_eq!(client.reaches(&media(2)).await, None, "the call is over");
    let (status, ..) = case.ask("DELETE", &location, "text/plain", "").await;
    assert_eq!(status, 404);
  }

  #[tokio::test]
  async fn the_numbers_of_a_call_reach_the_log() {
    let server = Server::start("a").await;
    let case = Case::start("log", &[&server], "").await;
    let location = case.offer("1").await;
    let client = Client::new(&case).await;
    client
      .reaches(&check("a1", "x", PASSWORD))
      .await
      .expect("a way");
    for number in [1, 2, 5, 4] {
      client.reaches(&media(number)).await.expect("an answer");
    }
    let status = case.status();
    let stream = &status.calls[0].from_client[0];
    assert_eq!((stream.stream, stream.payload_type), (9, 111));
    assert_eq!((stream.packets, stream.lost, stream.late), (4, 1, 1));
    assert!(stream.jitter_ms.is_some());
    assert_eq!(status.to_client.packets, 4);
    case.ask("DELETE", &location, "text/plain", "").await;
    case.gateway.stop().await;
    let log = fs::read_to_string(&case.log).expect("a log");
    let (id, rest) = log.trim_end().split_once(' ').expect("a line");
    assert_eq!(id, status.calls[0].id);
    assert!(!location.ends_with(id), "nobody finds the call with it");
    assert_eq!(rest, format!("{} 8 2 closed /live", server.http));
  }

  #[tokio::test]
  async fn a_client_can_move_to_another_address() {
    let server = Server::start("a").await;
    let case = Case::start("move", &[&server], "").await;
    case.offer("1").await;
    let hello = check("a1", "x", PASSWORD);
    let (before, after) = (Client::new(&case).await, Client::new(&case).await);
    let (_, port) = before.send(&hello).await.expect("a way");
    // At the same time, two addresses are two ways.
    let (_, other) = after.send(&hello).await.expect("a way");
    assert_ne!(port, other);
    // Later, it is one that moved, and the server doesn't notice.
    let moved = Client::new(&case).await;
    sleep(Duration::from_millis(400)).await;
    after.send(&media(1)).await.expect("still there");
    let (_, same) = moved.send(&hello).await.expect("a way");
    assert_eq!(same, port);
    let (_, same) = moved.send(&media(2)).await.expect("a way");
    assert_eq!(same, port);
  }

  #[tokio::test]
  async fn an_address_can_go_on_with_the_next_call() {
    let (a, b) = (Server::start("a").await, Server::start("b").await);
    let case = Case::start("next", &[&a, &b], "").await;
    case.offer("1").await;
    case.offer("1").await;
    let client = Client::new(&case).await;
    for name in ["a", "b"] {
      let hello = check(&format!("{name}1"), "x", PASSWORD);
      assert_eq!(client.reaches(&hello).await.as_deref(), Some(name));
      assert_eq!(client.reaches(&media(1)).await.as_deref(), Some(name));
    }
  }

  #[tokio::test]
  async fn new_names_of_a_call_count_too() {
    let server = Server::start("a").await;
    let case = Case::start("restart", &[&server], "").await;
    let location = case.offer("1").await;
    let client = Client::new(&case).await;
    let again = check("a1-again", "x", PASSWORD);
    assert_eq!(client.reaches(&again).await, None);
    let kind = "application/trickle-ice-sdpfrag";
    let (status, _, body) = case.ask("PATCH", &location, kind, OFFER).await;
    assert_eq!(status, 200);
    assert!(!body.contains(&server.media.port().to_string()), "{body}");
    assert_eq!(client.reaches(&again).await.as_deref(), Some("a"));
    assert_eq!(case.status().calls.len(), 1);
  }

  #[tokio::test]
  async fn calls_can_be_agreed_on_in_json() {
    let server = Server::start("a").await;
    let case = Case::start("json", &[&server], "").await;
    let offer = json!({ "type": "offer", "sdp": OFFER }).to_string();
    let (status, head, body) = case
      .ask("POST", "/live/1", "application/json", &offer)
      .await;
    assert_eq!(status, 200);
    assert!(head.contains("x-hides: true"));
    assert!(!body.contains(&server.media.port().to_string()), "{body}");
    let client = Client::new(&case).await;
    let hello = check("a1", "x", PASSWORD);
    assert_eq!(client.reaches(&hello).await.as_deref(), Some("a"));
  }

  #[tokio::test]
  async fn calls_can_be_agreed_on_in_a_websocket() {
    let server = Server::start("a").await;
    let case = Case::start("websocket", &[&server], "").await;
    let mut stream = TcpStream::connect(case.http).await.expect("a connection");
    let request = "GET /live/talk HTTP/1.1\r\nhost: a\r\nconnection: upgrade\r\nupgrade: websocket\r\n\
                   sec-websocket-key: AAAAAAAAAAAAAAAAAAAAAA==\r\nsec-websocket-version: 13\r\n\
                   sec-websocket-extensions: permessage-deflate\r\n\r\n";
    stream.write_all(request.as_bytes()).await.expect("sent");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
      head.push(stream.read_u8().await.expect("an answer"));
    }
    assert!(head.starts_with(b"HTTP/1.1 101"));
    let client = Client::new(&case).await;
    for call in ["1", "2"] {
      let offer = json!({ "call": call, "sdp": OFFER }).to_string();
      write_frame(&mut stream, &offer).await;
      let answer = timeout(SOON, read_frame(&mut stream))
        .await
        .expect("in time");
      assert!(answer.expect("an answer").contains("\"hides\":true"));
      let address = timeout(SOON, read_frame(&mut stream))
        .await
        .expect("in time");
      let address = address.expect("an address");
      assert!(
        address.contains(&case.media.port().to_string()),
        "{address}"
      );
      let hello = check(&format!("a{call}"), "x", PASSWORD);
      assert_eq!(client.reaches(&hello).await.as_deref(), Some("a"));
    }
    assert_eq!(case.status().calls.len(), 2);
  }

  #[tokio::test]
  async fn a_leaving_server_keeps_its_calls() {
    let (a, b) = (Server::start("a").await, Server::start("b").await);
    let case = Case::start("drain", &[&a, &b], "").await;
    let location = case.offer("1").await;
    let client = Client::new(&case).await;
    client
      .reaches(&check("a1", "x", PASSWORD))
      .await
      .expect("a way");
    let leaving = config(&[&a, &b], "", &case.log);
    let (http, state) = (format!("\"{}\"", a.http), "state = \"drain\"");
    let leaving = leaving.replace(&http, &format!("{{ address = {http}, {state} }}"));
    let config = Config::parse(&leaving).expect("a config");
    case.gateway.apply(config).await.expect("a good config");
    for name in ["5", "6", "7"] {
      case.offer(name).await;
      let hello = check(&format!("b{name}"), "x", PASSWORD);
      let new = Client::new(&case).await;
      assert_eq!(new.reaches(&hello).await.as_deref(), Some("b"));
    }
    assert_eq!(client.reaches(&media(1)).await.as_deref(), Some("a"));
    let active = |gateway: &Gateway| gateway.status().pools[0].servers[0].active;
    assert_eq!(active(&case.gateway), 1, "it can't be turned off yet");
    let (status, _, body) = case.ask("DELETE", &location, "text/plain", "").await;
    assert_eq!((status, &*body), (200, "a"));
    sleep(Duration::from_millis(50)).await;
    assert_eq!(active(&case.gateway), 0);
  }

  #[tokio::test]
  async fn calls_have_limits_and_an_end() {
    let server = Server::start("a").await;
    let case = Case::start(
      "limits",
      &[&server],
      "calls_per_client = 1\nsilence_seconds = 1",
    )
    .await;
    case.offer("1").await;
    let (status, ..) = case.ask("POST", "/live/2", "application/sdp", OFFER).await;
    assert_eq!(status, 429);
    sleep(Duration::from_millis(2200)).await;
    assert!(case.status().calls.is_empty(), "nobody came");
    case.offer("2").await;
    let (status, ..) = case
      .ask("POST", "/live/nowhere", "application/sdp", OFFER)
      .await;
    assert_eq!(status, 429);
    sleep(Duration::from_millis(2200)).await;
    let (status, ..) = case
      .ask("POST", "/live/nowhere", "application/sdp", OFFER)
      .await;
    assert_eq!(status, 502, "the server says nothing about a call");
    let long = "x".repeat(1_100_000);
    let (status, ..) = case.ask("POST", "/live/3", "application/sdp", &long).await;
    assert_eq!(status, 413);
  }

  /// One message to a relay, signed by somebody with this name and password.
  fn to_relay(code: u16, attributes: &[(u16, &[u8])], key: Option<&[u8]>) -> Vec<u8> {
    let mut body = Vec::new();
    for (kind, value) in attributes {
      body.extend(kind.to_be_bytes());
      body.extend(
        u16::try_from(value.len())
          .expect("a short one")
          .to_be_bytes(),
      );
      body.extend(*value);
      body.resize(body.len().next_multiple_of(4), 0);
    }
    let length = body.len() + if key.is_some() { 24 } else { 0 };
    let mut bytes = code.to_be_bytes().to_vec();
    bytes.extend(u16::try_from(length).expect("a short one").to_be_bytes());
    bytes.extend([0x21, 0x12, 0xa4, 0x42, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    bytes.extend(body);
    if let Some(key) = key {
      let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
      let signature = hmac::sign(&key, &bytes);
      bytes.extend([0, 8, 0, 20]);
      bytes.extend(signature.as_ref());
    }
    bytes
  }

  /// The kind of a message, and its attributes.
  async fn from_relay(stream: &mut TcpStream) -> (u16, Vec<(u16, Vec<u8>)>) {
    let read = async {
      let code = stream.read_u16().await.expect("a kind");
      let length = usize::from(stream.read_u16().await.expect("a length"));
      let mut rest = vec![0; 16 + length];
      stream.read_exact(&mut rest).await.expect("the rest");
      let mut attributes = Vec::new();
      let mut rest = &rest[16..];
      while let [k1, k0, l1, l0, after @ ..] = rest {
        let length = usize::from(u16::from_be_bytes([*l1, *l0]));
        attributes.push((u16::from_be_bytes([*k1, *k0]), after[..length].to_vec()));
        rest = &after[length.next_multiple_of(4)..];
      }
      (code, attributes)
    };
    timeout(SOON, read).await.expect("in time")
  }

  #[tokio::test]
  async fn a_client_without_udp_comes_over_tcp() {
    let server = Server::start("a").await;
    // The relay is on the address of HTTP, whose port nobody knows yet.
    let port = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let http = port.local_addr().expect("an address").to_string();
    drop(port);
    let log = std::env::temp_dir().join(format!("limentin-webrtc-{}-relay", std::process::id()));
    let relay = format!("relay = {{ listen = \"{http}\", urls = \"turn:{http}?transport=tcp\" }}");
    let text = config(&[&server], &relay, &log);
    let text = text.replacen("127.0.0.1:0", &http, 1);
    let gateway = Gateway::start(Config::parse(&text).expect("a config")).await;
    let gateway = gateway.expect("a gateway");
    let case = Case {
      http: gateway.addresses().await[0],
      media: gateway.webrtc_addresses().await[0],
      gateway,
      log,
    };
    // HTTP is still there, and says how to come over TCP.
    case.offer("1").await;
    let (_, head, _) = case.ask("OPTIONS", "/live/1", "text/plain", "").await;
    let link = header(&head, "link");
    assert!(
      link.starts_with(&format!("<turn:{http}?transport=tcp>; rel=\"ice-server\"")),
      "{link}"
    );
    let mut quoted = link.split('"').skip(3).step_by(2);
    let name = quoted.next().expect("a name").to_owned();
    let offer = case.ask("POST", "/live/2", "application/sdp", OFFER).await;
    assert!(offer.1.contains("rel=\"ice-server\""), "{}", offer.1);

    let mut stream = TcpStream::connect(case.http).await.expect("a connection");
    let udp: &[u8] = &[17, 0, 0, 0];
    let ask = to_relay(3, &[(0x19, udp)], None);
    stream.write_all(&ask).await.expect("sent");
    let (code, about) = from_relay(&mut stream).await;
    assert_eq!(code, 0x113, "it wants a password");
    let value = |wanted: u16| {
      let mut about = about.iter().filter(|(kind, _)| *kind == wanted);
      about.next().expect("an attribute").1.clone()
    };
    let (realm, nonce) = (value(0x14), value(0x15));
    let wrong: &[(u16, &[u8])] = &[
      (6, name.as_bytes()),
      (0x14, &realm),
      (0x15, &nonce),
      (0x19, udp),
    ];
    stream
      .write_all(&to_relay(3, wrong, Some(b"guessed")))
      .await
      .expect("sent");
    assert_eq!(from_relay(&mut stream).await.0, 0x113);
    assert_eq!(case.status().relays, 1);
    // The unit tests of the crate webrtc go on from here, and the demo does it with a browser.
    drop(stream);
    sleep(Duration::from_millis(100)).await;
    assert_eq!(case.status().relays, 0);
  }

  /// The way to the process before.
  struct Older(Arc<Gateway>);

  impl Elsewhere for Older {
    fn pass_on(&self, _: &[u8], _: Moved<'_>) -> bool {
      false
    }

    fn pass_to_older(&self, for_calls: bool, moved: Moved<'_>) -> bool {
      self.0.came_back(for_calls, moved);
      true
    }

    fn send_back(&self, _: &Name, _: Moved<'_>) {}
  }

  impl Others for Older {
    fn settle(&self) -> Waiting<'_> {
      Box::pin(async {})
    }

    fn renew<'a>(&'a self, _: &'a Name, _: String) -> Waiting<'a> {
      Box::pin(async {})
    }

    fn tell(&self, _: Said) {}

    fn members(&self) -> Vec<(String, bool)> {
      Vec::new()
    }
  }

  #[tokio::test]
  async fn a_call_goes_on_in_the_next_process() {
    let servers = [Server::start("a").await, Server::start("b").await];
    let mut case = Case::start("process", &[&servers[0], &servers[1]], "").await;
    let location = case.offer("1").await;
    let client = Client::new(&case).await;
    let hello = check("a1", "x", PASSWORD);
    client.reaches(&hello).await.expect("a way");

    let old = Arc::clone(&case.gateway);
    let sockets = old.sockets().all().expect("sockets").into_iter().collect();
    let before = Before {
      sockets: Sockets::given(sockets),
      run: Some(old.run()),
    };
    let new = Gateway::prepare(old.config(), before).await;
    let new = new.expect("a gateway");
    new.work_with(Arc::new(Older(Arc::clone(&old))));
    new.open().await.expect("the same addresses");
    old.give_away();
    for (door, news) in old.parts().call_news(true) {
      new.parts().hear_call(&door, news);
    }
    case.gateway = Arc::clone(&new);
    // The old one reads once more, because it was waiting for a packet.
    let _ = client.reaches(&media(1)).await;
    let (name, port) = client.send(&media(2)).await.expect("the old one has it");
    assert_eq!(name, "a");
    assert_eq!(new.status().webrtc[0].calls[0].paths, 0);
    // From its next check on, the new one knows the client.
    let (_, other) = client.send(&hello).await.expect("a way");
    assert_ne!(port, other);
    old.stop().await;
    assert_eq!(client.reaches(&media(3)).await.as_deref(), Some("a"));
    assert_eq!(new.status().webrtc[0].calls[0].paths, 1);
    for _ in 0..3 {
      let (_, _, body) = case.ask("GET", &location, "text/plain", "").await;
      assert_eq!(body, "a", "requests about the call still find its server");
    }
    case.ask("DELETE", &location, "text/plain", "").await;
    assert_eq!(client.reaches(&media(4)).await, None);
  }
}
