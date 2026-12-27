//! Forward proxies in a real gateway, with real sockets on both sides.
#![cfg(test)]

mod tests {
  use std::path::PathBuf;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;
  use std::{fs, net::SocketAddr};

  use base64::Engine;
  use base64::prelude::BASE64_STANDARD;
  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream, UdpSocket};
  use tokio::time::{sleep, timeout};

  const SOON: Duration = Duration::from_secs(5);
  /// `ann` with the password `secret`.
  const ANN: &str = "ann:$6$limentin$D7yec06cEZiPshVbrf7lbiECWs9tILrCJ1EvilX0fXOJE98AnAjhRem7HWxiyoQBUGJLNpOkS6hHNERhv.b0U0\n";

  struct Folder(PathBuf);

  impl Folder {
    fn new(test: &str) -> Self {
      let folder = std::env::temp_dir().join(format!("limentin-fw-{}-{test}", std::process::id()));
      fs::create_dir_all(&folder).expect("a folder");
      Self(folder)
    }

    fn with(&self, name: &str, content: &str) -> String {
      let file = self.0.join(name);
      fs::write(&file, content).expect("a file");
      file.display().to_string()
    }
  }

  impl Drop for Folder {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  async fn gateway(text: &str) -> (Arc<Gateway>, SocketAddr) {
    let config = Config::parse(text).expect("a config");
    let gateway = Gateway::start(config).await.expect("a gateway");
    let address = gateway.addresses().await[0];
    (gateway, address)
  }

  /// A proxy with these lines, which only lets clients go to this port of `localhost`.
  async fn proxy(more: &str, port: u16) -> (Arc<Gateway>, SocketAddr) {
    gateway(&config(more, port)).await
  }

  fn config(more: &str, port: u16) -> String {
    format!(
      r#"
      [[forward_proxies]]
      name = "out"
      listen = "127.0.0.1:0"
      clients = ["127.0.0.1"]
      {more}
      [[forward_proxies.allow]]
      to = ["localhost", "127.0.0.0/8"]
      ports = [{port}]
      private = ["127.0.0.0/8"]
      udp = true
      [[forward_proxies.allow]]
      to = "*.localhost"
      "#
    )
  }

  /// Sends back what it gets.
  async fn echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
          let (mut read, mut write) = stream.split();
          let _ = tokio::io::copy(&mut read, &mut write).await;
          let _ = write.shutdown().await;
        });
      }
    });
    address
  }

  /// Answers requests with their own heads, and counts connections.
  async fn web() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    let count = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&count);
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        counted.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
          loop {
            let head = head(&mut stream).await;
            if head.is_empty() {
              return;
            }
            let answer = format!(
              "HTTP/1.1 200 OK\r\nConnection: x-hop\r\nX-Hop: 1\r\nContent-Length: {}\r\n\r\n{head}",
              head.len()
            );
            if stream.write_all(answer.as_bytes()).await.is_err() {
              return;
            }
          }
        });
      }
    });
    (address, count)
  }

  /// Up to the empty line, or as much as there is.
  async fn head(stream: &mut (impl AsyncReadExt + Unpin)) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
      match timeout(SOON, stream.read_u8()).await.expect("in time") {
        Ok(byte) => head.push(byte),
        Err(_) => break,
      }
    }
    String::from_utf8(head).expect("a text")
  }

  async fn ask(proxy: SocketAddr, question: &str) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(proxy).await.expect("a connection");
    stream.write_all(question.as_bytes()).await.expect("sent");
    let head = head(&mut stream).await;
    (stream, head)
  }

  async fn connect(proxy: SocketAddr, to: &str, more: &str) -> (TcpStream, String) {
    ask(
      proxy,
      &format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n{more}\r\n"),
    )
    .await
  }

  async fn says(stream: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin), text: &str) {
    stream.write_all(text.as_bytes()).await.expect("sent");
    let mut back = vec![0; text.len()];
    let read = timeout(SOON, stream.read_exact(&mut back)).await;
    read.expect("in time").expect("an answer");
    assert_eq!(back, text.as_bytes());
  }

  fn basic(name: &str, password: &str) -> String {
    let both = BASE64_STANDARD.encode(format!("{name}:{password}"));
    format!("Proxy-Authorization: Basic {both}\r\n")
  }

  #[tokio::test]
  async fn a_tunnel_leads_to_what_is_listed_and_nowhere_else() {
    let port = echo().await.port();
    let (gateway, proxy) = proxy("", port).await;
    let (mut stream, head) = connect(proxy, &format!("localhost:{port}"), "").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
      !head.to_ascii_lowercase().contains("content-length"),
      "{head}"
    );
    says(&mut stream, "hello").await;
    let (mut stream, _) = connect(proxy, &format!("127.0.0.1:{port}"), "").await;
    says(&mut stream, "by its address").await;
    drop(stream);
    for (to, status, error) in [
      ("example.com:443".to_owned(), 403, "http_request_denied"),
      ("localhost:1".to_owned(), 403, "http_request_denied"),
      (format!("10.0.0.1:{port}"), 403, "http_request_denied"),
      (format!("[::1]:{port}"), 403, "http_request_denied"),
      (format!("127.1:{port}"), 400, "http_request_error"),
    ] {
      let (_, head) = connect(proxy, &to, "").await;
      assert!(
        head.starts_with(&format!("HTTP/1.1 {status}")),
        "{to}: {head}"
      );
      assert!(
        head.contains(&format!("proxy-status: limentin; error={error}")),
        "{head}"
      );
    }
    sleep(Duration::from_millis(50)).await;
    let status = gateway.status().forward_proxies.remove(0);
    assert_eq!(status.connections, 7);
    let refused: u64 = status.refused.iter().map(|(_, count)| count).sum();
    assert_eq!(refused, 5);
    let by_address = status
      .flows
      .iter()
      .find(|flow| flow.destination.starts_with("127."));
    assert_eq!(
      by_address.map(|flow| (flow.received, flow.sent)),
      Some((14, 14))
    );
  }

  #[tokio::test]
  async fn a_name_that_leads_inside_is_refused() {
    let port = echo().await.port();
    let open = config("", port).replace("private = [\"127.0.0.0/8\"]", "");
    // Without the network, which would have to be in private too.
    let closed = open.replace(", \"127.0.0.0/8\"", "");
    let (_gateway, proxy) = gateway(&closed).await;
    let (_, head) = connect(proxy, &format!("localhost:{port}"), "").await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    assert!(head.contains("destination_ip_prohibited"), "{head}");
  }

  #[tokio::test]
  async fn the_proxy_does_not_lead_to_itself() {
    let free = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let port = free.local_addr().expect("an address").port();
    drop(free);
    let text = config("", port).replace("127.0.0.1:0", &format!("127.0.0.1:{port}"));
    let (_gateway, proxy) = gateway(&text).await;
    let (_, head) = connect(proxy, &format!("localhost:{port}"), "").await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
  }

  #[tokio::test]
  async fn strangers_are_refused() {
    let port = echo().await.port();
    let text = config("", port).replace("clients = [\"127.0.0.1\"]", "clients = [\"10.0.0.0/8\"]");
    let (_gateway, proxy) = gateway(&text).await;
    let (_, head) = connect(proxy, &format!("localhost:{port}"), "").await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
  }

  #[tokio::test]
  async fn plain_requests_are_written_anew_and_share_connections() {
    let (server, connections) = web().await;
    let port = server.port();
    let (gateway, proxy) = proxy("", port).await;
    let question = format!(
      "GET http://localhost:{port}/a?b=c HTTP/1.1\r\nHost: localhost\r\n\
       Proxy-Connection: keep-alive\r\nProxy-Authorization: Basic x\r\n\
       Connection: x-mine\r\nX-Mine: 1\r\nAccept: */*\r\n\r\n"
    );
    let mut stream = TcpStream::connect(proxy).await.expect("a connection");
    for _ in 0..3 {
      stream.write_all(question.as_bytes()).await.expect("sent");
      let answer = head(&mut stream).await;
      assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
      assert!(answer.contains("via: 1.1 limentin"), "{answer}");
      assert!(!answer.contains("x-hop"), "{answer}");
      let seen = head(&mut stream).await.to_ascii_lowercase();
      assert!(seen.starts_with("get /a?b=c http/1.1\r\n"), "{seen}");
      assert!(
        seen.contains(&format!("host: localhost:{port}\r\n")),
        "{seen}"
      );
      assert!(
        !seen.contains("proxy-") && !seen.contains("x-mine"),
        "{seen}"
      );
      sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(connections.load(Ordering::Relaxed), 1);
    drop(stream);
    for (target, status) in [
      ("http://example.com/".to_owned(), 403),
      (format!("https://localhost:{port}/"), 400),
      ("/".to_owned(), 400),
    ] {
      let (_, head) = ask(
        proxy,
        &format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
      )
      .await;
      assert!(
        head.starts_with(&format!("HTTP/1.1 {status}")),
        "{target}: {head}"
      );
    }
    sleep(Duration::from_millis(50)).await;
    assert_eq!(
      gateway.status().forward_proxies[0].destinations[0].connections,
      3
    );
  }

  #[tokio::test]
  async fn a_password_opens_the_way() {
    let port = echo().await.port();
    let folder = Folder::new("password");
    let more = format!("passwords = \"{}\"", folder.with("users", ANN));
    let (_gateway, proxy) = proxy(&more, port).await;
    let to = format!("localhost:{port}");
    for wrong in [String::new(), basic("ann", "wrong"), basic("bob", "secret")] {
      let (_, head) = connect(proxy, &to, &wrong).await;
      assert!(head.starts_with("HTTP/1.1 407"), "{head}");
      assert!(
        head.contains("proxy-authenticate: Basic realm=\"out\""),
        "{head}"
      );
    }
    let (mut stream, head) = connect(proxy, &to, &basic("ann", "secret")).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    says(&mut stream, "hello").await;
  }

  #[tokio::test]
  async fn some_destinations_are_for_some_users() {
    let port = echo().await.port();
    let folder = Folder::new("users");
    let more = format!("passwords = \"{}\"", folder.with("users", ANN));
    let text = config(&more, port).replace("udp = true", "users = [\"bob\"]");
    let (_gateway, proxy) = gateway(&text).await;
    let to = format!("localhost:{port}");
    let (_, head) = connect(proxy, &to, &basic("ann", "secret")).await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
  }

  #[tokio::test]
  async fn a_tunnel_goes_through_http2() {
    let port = echo().await.port();
    let listener = "[[listeners]]\naddress = \"127.0.0.1:0\"\nhttp2 = true\n";
    let (_gateway, proxy) = gateway(&(listener.to_owned() + &config("", port))).await;
    let stream = TcpStream::connect(proxy).await.expect("a connection");
    let (mut client, connection) = h2::client::handshake(stream).await.expect("HTTP/2");
    tokio::spawn(connection);
    let connect = |to: String| {
      let request = http::Request::builder().method("CONNECT").uri(to);
      request.body(()).expect("a request")
    };
    let sent = client.send_request(connect(format!("localhost:{port}")), false);
    let (answer, mut send) = sent.expect("sent");
    let answer = answer.await.expect("an answer");
    assert_eq!(answer.status(), 200);
    send.send_data("hello".into(), false).expect("sent");
    let mut body = answer.into_body();
    let back = timeout(SOON, body.data()).await.expect("in time");
    assert_eq!(&back.expect("data").expect("no error")[..], b"hello");
    let sent = client.send_request(connect("example.com:443".to_owned()), true);
    let answer = sent.expect("sent").0.await.expect("an answer");
    assert_eq!(answer.status(), 403);
  }

  async fn socks(proxy: SocketAddr, port: u16, sign_in: Option<(&str, &str)>) -> (TcpStream, u8) {
    let mut stream = TcpStream::connect(proxy).await.expect("a connection");
    let mut hello: Vec<u8> = vec![5, 1, u8::from(sign_in.is_some()) * 2];
    if let Some((name, password)) = sign_in {
      hello.push(1);
      for text in [name, password] {
        hello.push(u8::try_from(text.len()).expect("short"));
        hello.extend(text.as_bytes());
      }
    }
    hello.extend([5, 1, 0, 3, 9]);
    hello.extend(b"localhost");
    hello.extend(port.to_be_bytes());
    // One by one, so that every border is met.
    for byte in hello {
      if stream.write_all(&[byte]).await.is_err() {
        break;
      }
    }
    let mut answer = vec![0; if sign_in.is_some() { 14 } else { 12 }];
    let read = timeout(SOON, stream.read_exact(&mut answer)).await;
    let code = match read.expect("in time") {
      Ok(_) => answer[answer.len() - 9],
      Err(_) => 255,
    };
    (stream, code)
  }

  #[tokio::test]
  async fn socks5_shares_the_address_with_http() {
    let port = echo().await.port();
    let (_gateway, proxy) = proxy("protocols = [\"http\", \"socks5\"]", port).await;
    let (mut stream, code) = socks(proxy, port, None).await;
    assert_eq!(code, 0);
    says(&mut stream, "hello").await;
    assert_eq!(socks(proxy, 1, None).await.1, 2);
    let (mut stream, _) = connect(proxy, &format!("localhost:{port}"), "").await;
    says(&mut stream, "hello").await;
  }

  #[tokio::test]
  async fn socks5_knows_passwords() {
    let port = echo().await.port();
    let folder = Folder::new("socks");
    let users = folder.with("users", ANN);
    let more = format!("protocols = [\"socks5\"]\npasswords = \"{users}\"");
    let text = config(&more, port).replace("udp = true", "");
    let (_gateway, proxy) = gateway(&text).await;
    let (mut stream, code) = socks(proxy, port, Some(("ann", "secret"))).await;
    assert_eq!(code, 0);
    says(&mut stream, "hello").await;
    assert_eq!(socks(proxy, port, Some(("ann", "wrong"))).await.1, 255);
    assert_eq!(socks(proxy, port, None).await.1, 255);
    let (_, head) = connect(proxy, &format!("localhost:{port}"), "").await;
    assert_eq!(head, "", "HTTP isn't on");
  }

  async fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
    let address = socket.local_addr().expect("an address");
    tokio::spawn(async move {
      let mut packet = [0; 2048];
      while let Ok((count, from)) = socket.recv_from(&mut packet).await {
        let _ = socket.send_to(&packet[..count], from).await;
      }
    });
    address
  }

  #[tokio::test]
  async fn udp_goes_through_http1_in_capsules() {
    let port = udp_echo().await.port();
    let (_gateway, proxy) = proxy("", port).await;
    let question = |host: &str| {
      format!(
        "GET /.well-known/masque/udp/{host}/{port}/ HTTP/1.1\r\nHost: proxy\r\n\
         Connection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n"
      )
    };
    let (mut stream, head) = ask(proxy, &question("localhost")).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(head.contains("upgrade: connect-udp"), "{head}");
    assert!(head.contains("capsule-protocol: ?1"), "{head}");
    // An unknown capsule and an unknown kind of datagram are left out.
    says_back(
      &mut stream,
      b"\x21\x02xx\x00\x02\x05z\x00\x06\x00hello",
      b"\x00\x06\x00hello",
    )
    .await;
    let (_, head) = ask(proxy, &question("example.com")).await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
  }

  async fn says_back(stream: &mut TcpStream, sent: &[u8], back: &[u8]) {
    stream.write_all(sent).await.expect("sent");
    let mut got = vec![0; back.len()];
    let read = timeout(SOON, stream.read_exact(&mut got)).await;
    read.expect("in time").expect("an answer");
    assert_eq!(got, back);
  }

  #[tokio::test]
  async fn the_next_proxy_is_asked() {
    let echo = echo().await.port();
    let (web, _) = web().await;
    let web = web.port();
    let folder = Folder::new("next");
    let users = folder.with("users", ANN);
    let theirs = format!("passwords = \"{users}\"\nconnections_per_client = 3");
    let theirs = config(&theirs, echo).replace("ports = [", &format!("ports = [{web}, "));
    let (far, next) = gateway(&theirs).await;
    let password = folder.with("password", "secret\n");
    let ours = format!(
      r#"
      [[forward_proxies]]
      name = "near"
      listen = "127.0.0.1:0"
      clients = ["127.0.0.1"]
      next = {{ address = "{next}", user = "ann", password_file = "{password}" }}
      [[forward_proxies.allow]]
      to = "*"
      ports = ["1-65535"]
      "#
    );
    let (_near, proxy) = gateway(&ours).await;
    let (mut stream, head) = connect(proxy, &format!("localhost:{echo}"), "").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    says(&mut stream, "hello").await;
    let (_, head) = connect(proxy, "localhost:1", "").await;
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    let plain = format!("GET http://localhost:{web}/x HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let (mut stream, head) = ask(proxy, &plain).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let seen = self::head(&mut stream).await;
    assert!(seen.starts_with("GET /x HTTP/1.1"), "{seen}");
    assert!(!seen.to_ascii_lowercase().contains("proxy-"), "{seen}");
    drop(stream);
    sleep(Duration::from_millis(50)).await;
    let flows = far.status().forward_proxies.remove(0).flows;
    assert!(flows.iter().all(|flow| flow.client == "ann"), "{flows:?}");
  }

  #[tokio::test]
  async fn one_client_gets_only_so_many_tunnels() {
    let port = echo().await.port();
    let (_gateway, proxy) = proxy("connections_per_client = 2", port).await;
    let to = format!("localhost:{port}");
    let (one, _) = connect(proxy, &to, "").await;
    let (_two, _) = connect(proxy, &to, "").await;
    let (_, head) = connect(proxy, &to, "").await;
    assert!(head.starts_with("HTTP/1.1 503"), "{head}");
    drop(one);
    sleep(Duration::from_millis(100)).await;
    let (_, head) = connect(proxy, &to, "").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
  }

  #[tokio::test]
  async fn rules_and_logs_know_the_destination() {
    let port = echo().await.port();
    let folder = Folder::new("rules");
    let log = folder.0.join("log");
    let text = format!(
      r#"
      {}
      [[access_logs]]
      file = "{}"
      line = "${{virtual_server}} ${{protocol}} ${{client}} ${{host}}:${{destination.port}} ${{status}} ${{refusal}} ${{bytes_sent}}"
      "#,
      config(
        "rules = [{ when = 'host == \"127.0.0.1\"', refuse = true }]",
        port
      ),
      log.display()
    );
    let (gateway, proxy) = gateway(&text).await;
    let (_, head) = connect(proxy, &format!("127.0.0.1:{port}"), "").await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    let (mut stream, _) = connect(proxy, &format!("localhost:{port}"), "").await;
    says(&mut stream, "hello").await;
    drop(stream);
    sleep(Duration::from_millis(50)).await;
    gateway.stop().await;
    let lines = fs::read_to_string(log).expect("a log");
    assert!(
      lines.contains(&format!(
        "out connect 127.0.0.1 127.0.0.1:{port} 403 rule 0"
      )),
      "{lines}"
    );
    assert!(
      lines.contains(&format!("out connect 127.0.0.1 localhost:{port} 200")),
      "{lines}"
    );
  }

  #[tokio::test]
  async fn the_metrics_have_each_listed_destination_and_each_reason() {
    let port = echo().await.port();
    let text = config("", port) + "\n[metrics]\nlisten = \"127.0.0.1:0\"";
    let (gateway, proxy) = gateway(&text).await;
    let (mut stream, _) = connect(proxy, &format!("localhost:{port}"), "").await;
    says(&mut stream, "hello").await;
    drop(stream);
    connect(proxy, "example.com:443", "").await;
    sleep(Duration::from_millis(50)).await;
    let address = gateway.metrics_address().await.expect("metrics");
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let question = b"GET /metrics HTTP/1.1\r\nHost: a\r\n\r\n";
    stream.write_all(question).await.expect("sent");
    let mut page = String::new();
    stream.read_to_string(&mut page).await.expect("a page");
    for line in [
      "forward_proxy_active{forward_proxy=\"out\"} 0",
      "forward_proxy_connections_total{forward_proxy=\"out\",listed_as=\"localhost\"} 1",
      "forward_proxy_sent_bytes_total{forward_proxy=\"out\",listed_as=\"localhost\"} 5",
      "forward_proxy_refused_total{forward_proxy=\"out\",reason=\"not-allowed\"} 1",
    ] {
      assert!(page.contains(line), "{line}: {page}");
    }
  }

  #[tokio::test]
  async fn a_server_that_is_gone_is_a_bad_gateway() {
    let gone = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let port = gone.local_addr().expect("an address").port();
    drop(gone);
    let (_gateway, proxy) = proxy("", port).await;
    let (_, head) = connect(proxy, &format!("localhost:{port}"), "").await;
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    assert!(head.contains("destination_unavailable"), "{head}");
  }
}
