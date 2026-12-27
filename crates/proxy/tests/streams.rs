//! TCP and UDP through a real gateway, with real sockets on both sides.
#![cfg(test)]

mod tests {
  use std::fs;
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::Arc;
  use std::time::Duration;

  use http::{HeaderMap, Method};
  use limentin_config::Config;
  use limentin_proxy::{Gateway, Question};
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream, UdpSocket};
  use tokio::time::{sleep, timeout};
  use tokio_rustls::client::TlsStream;
  use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
  use tokio_rustls::rustls::pki_types::pem::PemObject;
  use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
  use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
  use tokio_rustls::{TlsAcceptor, TlsConnector};

  const SOON: Duration = Duration::from_secs(5);

  /// A folder with an authority and certificates for db.test and web.test.
  struct Files {
    folder: PathBuf,
  }

  impl Drop for Files {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.folder);
    }
  }

  impl Files {
    fn new(test: &str) -> Self {
      let name = format!("limentin-streams-{}-{test}", std::process::id());
      let folder = std::env::temp_dir().join(name);
      fs::create_dir_all(&folder).expect("a folder");
      let mut params = CertificateParams::default();
      params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
      let key = KeyPair::generate().expect("a key");
      let authority = CertifiedIssuer::self_signed(params, key).expect("an authority");
      fs::write(folder.join("ca.pem"), authority.pem()).expect("a file");
      let key = KeyPair::generate().expect("a key");
      let hosts = ["db.test".to_owned(), "web.test".to_owned()];
      let params = CertificateParams::new(hosts).expect("hosts");
      let certificate = params.signed_by(&key, &authority).expect("a certificate");
      fs::write(folder.join("a.pem"), certificate.pem()).expect("a file");
      fs::write(folder.join("a.key"), key.serialize_pem()).expect("a file");
      Self { folder }
    }

    fn fill(&self, text: &str) -> String {
      let tls = r#"
        [[certificates]]
        name = "a"
        certificate = "DIR/a.pem"
        key = "DIR/a.key"
        [[listeners]]
        address = "127.0.0.1:0"
        tls = { certificates = ["a"] }
      "#;
      let text = text.replace("TLS", tls);
      text.replace("DIR", &self.folder.display().to_string())
    }

    fn client(&self) -> TlsConnector {
      let mut roots = RootCertStore::empty();
      let ca = CertificateDer::from_pem_file(self.folder.join("ca.pem")).expect("a certificate");
      roots.add(ca).expect("an authority");
      let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots);
      TlsConnector::from(Arc::new(config.with_no_client_auth()))
    }

    fn server(&self) -> TlsAcceptor {
      let certificate = CertificateDer::from_pem_file(self.folder.join("a.pem"));
      let key = PrivateKeyDer::from_pem_file(self.folder.join("a.key")).expect("a key");
      let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![certificate.expect("a certificate")], key);
      TlsAcceptor::from(Arc::new(config.expect("a server")))
    }

    async fn connect(&self, to: SocketAddr, host: &'static str) -> TlsStream<TcpStream> {
      let stream = TcpStream::connect(to).await.expect("a connection");
      self.start(stream, host).await.expect("TLS")
    }

    async fn start(
      &self,
      stream: TcpStream,
      host: &'static str,
    ) -> std::io::Result<TlsStream<TcpStream>> {
      let host = ServerName::try_from(host).expect("a host");
      self.client().connect(host, stream).await
    }
  }

  async fn gateway(text: &str) -> Arc<Gateway> {
    let config = Config::parse(text).expect("a config");
    Gateway::start(config).await.expect("a gateway")
  }

  async fn tcp(text: &str) -> (Arc<Gateway>, SocketAddr) {
    let gateway = gateway(text).await;
    let address = gateway.addresses().await[0];
    (gateway, address)
  }

  async fn udp(text: &str) -> (Arc<Gateway>, SocketAddr) {
    let gateway = gateway(text).await;
    let address = gateway.udp_addresses().await[0];
    (gateway, address)
  }

  /// Says its name, then what it gets.
  async fn tcp_server(name: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
          let _ = stream.write_all(name.as_bytes()).await;
          let (mut read, mut write) = stream.split();
          let _ = tokio::io::copy(&mut read, &mut write).await;
          let _ = write.shutdown().await;
        });
      }
    });
    address
  }

  /// Answers every datagram with its name and the same text.
  async fn udp_server(name: &'static str) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
    let address = socket.local_addr().expect("an address");
    tokio::spawn(async move {
      let mut buffer = vec![0; 65_536];
      while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
        let mut answer = name.as_bytes().to_vec();
        answer.extend(&buffer[..length]);
        let _ = socket.send_to(&answer, from).await;
      }
    });
    address
  }

  async fn closed_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    listener.local_addr().expect("an address")
  }

  /// Sends the text, says that there is no more, and reads to the end.
  async fn talk<S>(mut stream: S, text: &str) -> String
  where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
  {
    let all = async {
      let _ = stream.write_all(text.as_bytes()).await;
      let _ = stream.shutdown().await;
      let mut answer = Vec::new();
      let _ = stream.read_to_end(&mut answer).await;
      String::from_utf8_lossy(&answer).into_owned()
    };
    timeout(SOON, all).await.expect("an end")
  }

  async fn ask_tcp(to: SocketAddr, text: &str) -> String {
    talk(TcpStream::connect(to).await.expect("a connection"), text).await
  }

  async fn visitor(to: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
    socket.connect(to).await.expect("an address");
    socket
  }

  async fn ask_udp(socket: &UdpSocket, text: &[u8]) -> Option<Vec<u8>> {
    socket.send(text).await.expect("sent");
    let mut buffer = vec![0; 65_536];
    let length = timeout(Duration::from_secs(3), socket.recv(&mut buffer)).await;
    let length = length.ok()?.ok()?;
    buffer.truncate(length);
    Some(buffer)
  }

  fn stream(listen: &str, more: &str, servers: &[SocketAddr], pool: &str) -> String {
    let servers: Vec<String> = servers.iter().map(ToString::to_string).collect();
    format!(
      r#"
      [[pools]]
      name = "p"
      servers = {servers:?}
      {pool}
      [[streams]]
      name = "s"
      listen = "{listen}"
      pool = "p"
      {more}
      "#
    )
  }

  const HERE: &str = "127.0.0.1:0";
  const UDP: &str = "protocol = \"udp\"";

  #[tokio::test]
  async fn carries_tcp_both_ways_until_both_are_done() {
    let server = tcp_server("one ").await;
    let (gateway, address) = tcp(&stream(HERE, "", &[server], "")).await;
    let long = "x".repeat(3_000_000);
    assert_eq!(ask_tcp(address, &long).await, format!("one {long}"));
    let status = gateway.status();
    assert_eq!(status.virtual_servers[0].protocol, "tcp");
    assert_eq!(status.virtual_servers[0].requests, 1);
  }

  #[tokio::test]
  async fn another_server_takes_what_one_refuses() {
    let (gone, server) = (closed_port().await, tcp_server("two ").await);
    let (_gateway, address) = tcp(&stream(HERE, "", &[gone, server], "")).await;
    for _ in 0..6 {
      assert_eq!(ask_tcp(address, "x").await, "two x");
    }
  }

  #[tokio::test]
  async fn no_server_means_a_closed_connection() {
    let gone = closed_port().await;
    let (_gateway, address) = tcp(&stream(HERE, "", &[gone], "")).await;
    assert_eq!(ask_tcp(address, "").await, "");
  }

  #[tokio::test]
  async fn ends_tls_and_names_the_host_in_rules() {
    let files = Files::new("ends");
    let (one, two) = (tcp_server("one ").await, tcp_server("two ").await);
    let more = r#"rules = [{ when = "tls.host == 'web.test'", pool = "q" }]"#;
    let text = stream(HERE, more, &[one], "");
    let text = format!("TLS {text} [[pools]]\nname = \"q\"\nservers = [\"{two}\"]");
    let (_gateway, address) = tcp(&files.fill(&text)).await;
    let answer = talk(files.connect(address, "db.test").await, "x").await;
    assert_eq!(answer, "one x");
    let answer = talk(files.connect(address, "web.test").await, "x").await;
    assert_eq!(answer, "two x");
  }

  /// The server has the certificate, and the gateway only reads the name.
  #[tokio::test]
  async fn finds_the_stream_by_the_name_in_tls_without_ending_it() {
    let files = Files::new("passes");
    let secret = TcpListener::bind(HERE).await.expect("a port");
    let server = secret.local_addr().expect("an address");
    let acceptor = files.server();
    tokio::spawn(async move {
      while let Ok((stream, _)) = secret.accept().await {
        let mut stream = acceptor.accept(stream).await.expect("TLS");
        let _ = stream.write_all(b"secret").await;
        let _ = stream.shutdown().await;
      }
    });
    let more = "pass_tls = true\nhosts = [\"db.test\"]";
    let (gateway, address) = tcp(&stream(HERE, more, &[server], "")).await;
    let answer = talk(files.connect(address, "db.test").await, "").await;
    assert_eq!(answer, "secret");
    let stream = TcpStream::connect(address).await.expect("a connection");
    assert!(files.start(stream, "web.test").await.is_err());
    // Nonsense instead of TLS finds nobody either.
    assert_eq!(ask_tcp(address, "GET / HTTP/1.1\r\n\r\n").await, "");
    assert_eq!(gateway.status().virtual_servers[0].requests, 1);
  }

  #[tokio::test]
  async fn a_stream_and_a_web_site_share_an_address() {
    let files = Files::new("shares");
    let server = tcp_server("one ").await;
    let more = "hosts = [\"db.test\"]";
    let text = format!(
      r#"TLS {}
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      routes = [{{ path = "/", rules = [{{ answer = {{ text = "a page" }} }}] }}]
      "#,
      stream(HERE, more, &[server], "")
    );
    let (_gateway, address) = tcp(&files.fill(&text)).await;
    let answer = talk(files.connect(address, "db.test").await, "x").await;
    assert_eq!(answer, "one x");
    let request = "GET / HTTP/1.1\r\nHost: web.test\r\nConnection: close\r\n\r\n";
    let mut stream = files.connect(address, "web.test").await;
    stream.write_all(request.as_bytes()).await.expect("sent");
    let mut answer = String::new();
    let _ = timeout(SOON, stream.read_to_string(&mut answer)).await;
    assert!(answer.ends_with("a page"), "{answer}");
  }

  #[tokio::test]
  async fn waits_for_a_postgres_client_to_ask_for_tls() {
    const QUESTION: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];
    let files = Files::new("postgres");
    let server = tcp_server("one ").await;
    let text = stream(HERE, "start_tls = \"postgres\"", &[server], "");
    let (_gateway, address) = tcp(&files.fill(&format!("TLS {text}"))).await;
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    stream.write_all(&QUESTION).await.expect("sent");
    assert_eq!(stream.read_u8().await.expect("an answer"), b'S');
    let stream = files.start(stream, "db.test").await.expect("TLS");
    assert_eq!(talk(stream, "x").await, "one x");
    // Newer clients start at once.
    let stream = files.connect(address, "db.test").await;
    assert_eq!(talk(stream, "x").await, "one x");
    // Without TLS nobody gets in.
    let plain = "\0\0\0\u{8}\0\u{3}\0\0";
    assert!(ask_tcp(address, plain).await.contains("needs TLS"));
  }

  #[tokio::test]
  async fn speaks_tls_to_the_servers_of_a_stream() {
    let files = Files::new("backend");
    let server = tcp_server("one ").await;
    let inside = stream(HERE, "", &[server], "");
    let (_inner, next) = tcp(&files.fill(&format!("TLS {inside}"))).await;
    let tls = "tls = { authorities = \"DIR/ca.pem\", name = \"db.test\" }";
    let outside = files.fill(&stream(HERE, "", &[next], tls));
    let (_outer, address) = tcp(&outside).await;
    assert_eq!(ask_tcp(address, "x").await, "one x");
  }

  #[tokio::test]
  async fn rules_answer_refuse_and_limit() {
    let server = tcp_server("one ").await;
    let refuse = r#"rules = [{ when = "client in ['127.0.0.0/8']", refuse = true }]"#;
    let (gateway, address) = tcp(&stream(HERE, refuse, &[server], "")).await;
    let mut captured = gateway.capture(None, 1, false);
    assert_eq!(ask_tcp(address, "").await, "");
    let text = captured.recv().await.expect("a connection");
    assert!(text.contains("\"status\":403"), "{text}");
    assert!(text.contains("\"stream\":\"s\""), "{text}");

    let other = refuse.replace("127", "10");
    let (_gateway, address) = tcp(&stream(HERE, &other, &[server], "")).await;
    assert_eq!(ask_tcp(address, "x").await, "one x");

    let answer = r#"rules = [{ answer = { text = "you are ${client}" } }]"#;
    let (_gateway, address) = tcp(&stream(HERE, answer, &[server], "")).await;
    assert_eq!(ask_tcp(address, "").await, "you are 127.0.0.1");
  }

  #[tokio::test]
  async fn a_stream_has_no_more_connections_than_allowed() {
    let server = tcp_server("one ").await;
    let (gateway, address) = tcp(&stream(HERE, "connections = 1", &[server], "")).await;
    let mut first = TcpStream::connect(address).await.expect("a connection");
    let mut name = [0; 4];
    first.read_exact(&mut name).await.expect("a server");
    assert_eq!(ask_tcp(address, "x").await, "");
    assert_eq!(gateway.status().virtual_servers[0].refused, 1);
    assert_eq!(talk(first, "x").await, "x");
    sleep(Duration::from_millis(50)).await;
    assert_eq!(ask_tcp(address, "x").await, "one x");
  }

  #[tokio::test]
  async fn a_limiter_counts_connections_of_a_client() {
    let server = tcp_server("one ").await;
    let limiter = "limiters = [{ name = \"l\", by = \"${client}\", requests = 1, seconds = 60 }]";
    let text = stream(HERE, "rules = [{ limit = \"l\" }]", &[server], "");
    let (_gateway, address) = tcp(&format!("{limiter}\n{text}")).await;
    let mut answers = Vec::new();
    for _ in 0..4 {
      answers.push(ask_tcp(address, "x").await);
    }
    assert_eq!(answers[0], "one x");
    assert_eq!(answers[3], "");
  }

  #[cfg(target_os = "linux")]
  #[tokio::test]
  async fn an_address_of_its_own_wins_over_the_wildcard() {
    let port = closed_port().await.port();
    let (one, two) = (tcp_server("one ").await, tcp_server("two ").await);
    let all = stream(&format!("0.0.0.0:{port}"), "", &[one], "");
    let own = format!(
      r#"
      [[streams]]
      name = "own"
      listen = "127.0.0.9:{port}"
      rules = [{{ pool = "q" }}]
      [[pools]]
      name = "q"
      servers = ["{two}"]
      "#
    );
    let _gateway = gateway(&format!("{all}{own}")).await;
    let to = |ip: &str| format!("{ip}:{port}").parse().expect("an address");
    assert_eq!(ask_tcp(to("127.0.0.5"), "x").await, "one x");
    assert_eq!(ask_tcp(to("127.0.0.9"), "x").await, "two x");
  }

  #[tokio::test]
  async fn a_silent_connection_ends() {
    let server = tcp_server("one ").await;
    let (_gateway, address) = tcp(&stream(HERE, "idle_seconds = 1", &[server], "")).await;
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let mut all = Vec::new();
    let end = timeout(Duration::from_secs(4), stream.read_to_end(&mut all)).await;
    assert!(end.is_ok(), "still open");
  }

  #[tokio::test]
  async fn tells_the_server_who_the_client_is() {
    let server = tcp_server("").await;
    let text = stream(HERE, "", &[server], "send_proxy_protocol = \"v1\"");
    let (_gateway, address) = tcp(&text).await;
    let stream = TcpStream::connect(address).await.expect("a connection");
    let port = stream.local_addr().expect("an address").port();
    let head = format!(
      "PROXY TCP4 127.0.0.1 127.0.0.1 {port} {}\r\n",
      address.port()
    );
    assert_eq!(talk(stream, "x").await, format!("{head}x"));
  }

  #[tokio::test]
  async fn an_open_connection_survives_a_new_config() {
    let (one, two) = (tcp_server("one ").await, tcp_server("two ").await);
    let (gateway, address) = tcp(&stream(HERE, "", &[one], "")).await;
    let mut open = TcpStream::connect(address).await.expect("a connection");
    let mut name = [0; 4];
    open.read_exact(&mut name).await.expect("a server");
    let new = Config::parse(&stream(HERE, "", &[two], "")).expect("a config");
    gateway.apply(new).await.expect("applied");
    assert_eq!(ask_tcp(address, "x").await, "two x");
    assert_eq!(talk(open, "still here").await, "still here");
  }

  #[tokio::test]
  async fn a_client_keeps_its_udp_server() {
    let servers = [udp_server("one ").await, udp_server("two ").await];
    let (gateway, address) = udp(&stream(HERE, UDP, &servers, "")).await;
    let mut seen = Vec::new();
    // They stay, or the system may give the port of one to the next, which is then the same client.
    let mut clients = Vec::new();
    for _ in 0..4 {
      let client = visitor(address).await;
      let first = ask_udp(&client, b"x").await.expect("an answer");
      for _ in 0..3 {
        assert_eq!(ask_udp(&client, b"x").await.expect("an answer"), first);
      }
      seen.push(first);
      clients.push(client);
    }
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 2, "both servers get clients");
    let status = gateway.status();
    let stream = &status.virtual_servers[0];
    assert_eq!(
      (stream.protocol, stream.active, stream.requests),
      ("udp", 4, 4)
    );
  }

  #[tokio::test]
  async fn a_session_ends_after_its_answers() {
    let server = udp_server("one ").await;
    let more = format!("{UDP}\nanswers = 1");
    let (gateway, address) = udp(&stream(HERE, &more, &[server], "")).await;
    let client = visitor(address).await;
    assert_eq!(ask_udp(&client, b"x").await.expect("an answer"), b"one x");
    sleep(Duration::from_millis(50)).await;
    assert_eq!(gateway.status().virtual_servers[0].active, 0);
    assert_eq!(ask_udp(&client, b"y").await.expect("an answer"), b"one y");
  }

  /// One port is closed, which the system tells us. The other server is there and says nothing.
  #[tokio::test]
  async fn a_question_goes_to_the_next_server_without_an_answer() {
    let silent = UdpSocket::bind(HERE).await.expect("a port");
    let silent_address = silent.local_addr().expect("an address");
    let servers = [closed_port().await, silent_address, udp_server("ok ").await];
    let more = format!("{UDP}\nanswers = 1\nanswer_timeout_ms = 100");
    let pool = "retry = { attempts = 3 }";
    let (_gateway, address) = udp(&stream(HERE, &more, &servers, pool)).await;
    for _ in 0..6 {
      let client = visitor(address).await;
      assert_eq!(ask_udp(&client, b"x").await.expect("an answer"), b"ok x");
    }
  }

  #[tokio::test]
  async fn large_datagrams_arrive_whole() {
    let server = udp_server("one ").await;
    let (_gateway, address) = udp(&stream(HERE, UDP, &[server], "")).await;
    let client = visitor(address).await;
    // macOS sends no more than 9216 bytes at once.
    let most = if cfg!(target_os = "linux") {
      60_000
    } else {
      9_000
    };
    for size in [0, 1, 1400, 9_000, most] {
      let text = vec![7; size];
      let answer = ask_udp(&client, &text).await.expect("an answer");
      assert_eq!(answer.len(), size + 4);
    }
  }

  #[tokio::test]
  async fn udp_rules_answer_refuse_and_know_the_client() {
    let server = udp_server("one ").await;
    let refuse = format!("{UDP}\nrules = [{{ when = \"protocol == 'udp'\", refuse = true }}]");
    let (_gateway, address) = udp(&stream(HERE, &refuse, &[server], "")).await;
    let client = visitor(address).await;
    client.send(b"x").await.expect("sent");
    let mut buffer = [0; 10];
    let answer = timeout(Duration::from_millis(300), client.recv(&mut buffer)).await;
    assert!(answer.is_err(), "refused without a word");

    let answer = "rules = [{ answer = { text = \"${client}\" } }]";
    let answer = format!("{UDP}\n{answer}");
    let (_gateway, address) = udp(&stream(HERE, &answer, &[server], "")).await;
    let client = visitor(address).await;
    assert_eq!(
      ask_udp(&client, b"x").await.expect("an answer"),
      b"127.0.0.1"
    );
  }

  #[tokio::test]
  async fn too_many_udp_sessions_find_no_place() {
    let server = udp_server("one ").await;
    let text = format!(
      "metrics = {{ listen = \"127.0.0.1:0\" }}\nlimits = {{ udp_sessions = 1 }}\n{}",
      stream(HERE, UDP, &[server], "")
    );
    let (gateway, address) = udp(&text).await;
    let (first, second) = (visitor(address).await, visitor(address).await);
    assert!(ask_udp(&first, b"x").await.is_some());
    second.send(b"x").await.expect("sent");
    let mut buffer = [0; 10];
    let answer = timeout(Duration::from_millis(300), second.recv(&mut buffer)).await;
    assert!(answer.is_err());
    assert!(ask_udp(&first, b"x").await.is_some());
    let page = gateway.metrics_address().await.expect("an address");
    let ask = "GET /metrics HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    let mut page = TcpStream::connect(page).await.expect("a connection");
    page.write_all(ask.as_bytes()).await.expect("sent");
    let mut metrics = String::new();
    let _ = timeout(SOON, page.read_to_string(&mut metrics)).await;
    assert!(
      metrics.contains("udp_sessions_refused_total 1"),
      "{metrics}"
    );
  }

  #[tokio::test]
  async fn a_closed_udp_address_still_brings_the_last_answer() {
    let slow = UdpSocket::bind(HERE).await.expect("a port");
    let server = slow.local_addr().expect("an address");
    let more = format!("{UDP}\nanswers = 1\nanswer_timeout_ms = 3000");
    let (gateway, address) = udp(&stream(HERE, &more, &[server], "")).await;
    let client = visitor(address).await;
    client.send(b"x").await.expect("sent");
    let mut buffer = [0; 10];
    let (_, from) = slow.recv_from(&mut buffer).await.expect("a question");
    let stop = tokio::spawn(async move { gateway.stop().await });
    sleep(Duration::from_millis(100)).await;
    slow.send_to(b"late", from).await.expect("sent");
    let length = timeout(SOON, client.recv(&mut buffer)).await;
    assert_eq!(length.expect("in time").expect("an answer"), 4);
    timeout(SOON, stop).await.expect("an end").expect("stopped");
  }

  /// Linux only, because other systems have no other addresses on this computer.
  #[cfg(target_os = "linux")]
  #[tokio::test]
  async fn one_socket_serves_all_addresses_and_answers_from_the_right_one() {
    let port = {
      let free = UdpSocket::bind("0.0.0.0:0").await.expect("a port");
      free.local_addr().expect("an address").port()
    };
    let (one, two) = (udp_server("one ").await, udp_server("two ").await);
    let text = format!(
      r#"
      pools = [{{ name = "p", servers = ["{one}"] }}, {{ name = "q", servers = ["{two}"] }}]
      [[streams]]
      name = "all"
      protocol = "udp"
      listen = "0.0.0.0:{port}"
      pool = "p"
      [[streams]]
      name = "one"
      protocol = "udp"
      listen = "127.0.0.9:{port}"
      pool = "q"
      "#
    );
    let gateway = gateway(&text).await;
    assert_eq!(gateway.udp_addresses().await.len(), 1);
    // A connected socket only hears the address that it asked.
    for (ip, answer) in [("127.0.0.5", b"one x"), ("127.0.0.9", b"two x")] {
      let to = format!("{ip}:{port}").parse().expect("an address");
      let client = visitor(to).await;
      assert_eq!(ask_udp(&client, b"x").await.expect("an answer"), answer);
    }
  }

  #[tokio::test]
  async fn explains_a_stream() {
    let server = tcp_server("one ").await;
    let more = r#"
      hosts = ["db.test"]
      pass_tls = true
      rules = [{ when = "client in ['10.0.0.0/8']", refuse = true }]
    "#;
    let text = stream("127.0.0.1:0", more, &[server], "");
    let gateway = gateway(&text).await;
    let explain = |url: &str, client: &str| {
      let question = Question {
        method: Method::GET,
        url: url.parse().expect("an address"),
        headers: HeaderMap::new(),
        client: Some(client.parse().expect("an address")),
      };
      gateway.explain(question).expect("a story").join("\n")
    };
    let story = explain("tcp://db.test:0", "10.1.1.1");
    assert!(story.ends_with("the gateway closes it"), "{story}");
    let story = explain("tcp://db.test:0", "11.1.1.1");
    assert!(story.ends_with("pool p gets it"), "{story}");
    let story = explain("tcp://web.test:0", "11.1.1.1");
    assert!(story.contains("has the host web.test"), "{story}");
    assert!(explain("udp://db.test:0", "11.1.1.1").starts_with("no stream"));
  }
}
