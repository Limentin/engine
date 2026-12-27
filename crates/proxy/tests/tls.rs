//! TLS, HTTP/2, WebSocket and gRPC through real gateways. Often two of them: the first one speaks
//! TLS to the second one, so both sides are ours and both are tested.
#![cfg(test)]

mod tests {
  use std::fs;
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::Arc;
  use std::time::Duration;

  use bytes::Bytes;
  use http::{HeaderMap, HeaderValue, Request, Response};
  use http_body_util::{BodyExt, Full};
  use hyper::body::Incoming;
  use hyper::client::conn::http2 as client;
  use hyper::server::conn::http2 as server;
  use hyper::service::service_fn;
  use hyper_util::rt::{TokioExecutor, TokioIo};
  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer, IsCa,
    KeyIdMethod, KeyPair, RevokedCertParams, SerialNumber, date_time_ymd,
  };
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::{sleep, timeout};

  const SECOND: Duration = Duration::from_secs(1);

  /// A folder with an authority and what it signed.
  struct Files {
    folder: PathBuf,
    authority: CertifiedIssuer<'static, KeyPair>,
  }

  impl Files {
    fn new(test: &str) -> Self {
      let folder =
        std::env::temp_dir().join(format!("limentin-proxy-{}-{test}", std::process::id()));
      fs::create_dir_all(&folder).expect("a folder");
      let mut params = CertificateParams::default();
      params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
      let key = KeyPair::generate().expect("a key");
      let authority = CertifiedIssuer::self_signed(params, key).expect("an authority");
      fs::write(folder.join("ca.pem"), authority.pem()).expect("a file");
      Self { folder, authority }
    }

    fn sign(&self, name: &str, host: &str) {
      let key = KeyPair::generate().expect("a key");
      let mut params = CertificateParams::new([host.to_owned()]).expect("a host");
      params.serial_number = Some(serial(name));
      let certificate = params
        .signed_by(&key, &self.authority)
        .expect("a certificate");
      let write = |end: &str, text: String| {
        fs::write(self.folder.join(format!("{name}.{end}")), text).expect("a file");
      };
      write("key", key.serialize_pem());
      write("pem", certificate.pem());
    }

    /// `DIR` in the text stands for the folder.
    async fn gateway(&self, text: &str) -> (Arc<Gateway>, SocketAddr) {
      let text = text.replace("DIR", &self.folder.display().to_string());
      let gateway = Gateway::start(Config::parse(&text).expect("a config"))
        .await
        .expect("a gateway");
      let address = gateway.addresses().await[0];
      (gateway, address)
    }

    /// Speaks TLS as shop.test and sends to `backend` without TLS.
    async fn outer(
      &self,
      backend: SocketAddr,
      tls: &str,
      pool: &str,
    ) -> (Arc<Gateway>, SocketAddr) {
      self.sign("shop", "shop.test");
      let text = format!(
        r#"
        [[certificates]]
        name = "shop"
        certificate = "DIR/shop.pem"
        key = "DIR/shop.key"
        [[listeners]]
        address = "127.0.0.1:0"
        tls = {{ certificates = ["shop"] {tls} }}
        [[virtual_servers]]
        name = "v"
        listen = "127.0.0.1:0"
        routes = [{{ path = "/", pool = "p" }}]
        [[pools]]
        name = "p"
        servers = ["{backend}"]
        {pool}
        "#
      );
      self.gateway(&text).await
    }

    /// Takes plain HTTP/1 and speaks TLS to `next`.
    async fn inner(&self, next: SocketAddr, tls: &str) -> (Arc<Gateway>, SocketAddr) {
      let text = format!(
        r#"
        [[virtual_servers]]
        name = "v"
        listen = "127.0.0.1:0"
        routes = [{{ path = "/", pool = "p" }}]
        [[pools]]
        name = "p"
        servers = ["{next}"]
        tls = {{ authorities = "DIR/ca.pem", name = "shop.test" {tls} }}
        "#
      );
      self.gateway(&text).await
    }
  }

  fn serial(name: &str) -> SerialNumber {
    SerialNumber::from_slice(name.as_bytes())
  }

  impl Drop for Files {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.folder);
    }
  }

  /// Answers a request with what it got. After an upgrade it sends back every byte.
  async fn mirror() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
          loop {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
              let Ok(byte) = stream.read_u8().await else {
                return;
              };
              head.push(byte);
            }
            let head = String::from_utf8_lossy(&head).to_lowercase();
            if head.contains("upgrade: websocket") {
              let yes = "HTTP/1.1 101 Yes\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";
              let _ = stream.write_all(yes.as_bytes()).await;
              let (mut from, mut to) = stream.split();
              let _ = tokio::io::copy(&mut from, &mut to).await;
              return;
            }
            let answer = format!(
              "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{head}",
              head.len()
            );
            let _ = stream.write_all(answer.as_bytes()).await;
          }
        });
      }
    });
    address
  }

  async fn talk(address: SocketAddr, text: &str) -> String {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    stream.write_all(text.as_bytes()).await.expect("a write");
    let mut all = Vec::new();
    let _ = timeout(5 * SECOND, stream.read_to_end(&mut all)).await;
    String::from_utf8_lossy(&all).into_owned()
  }

  const GET: &str = "GET /x HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\
                     Client-Cert: :fake:\r\nCookie: a=1\r\n\r\n";

  #[tokio::test]
  async fn two_gateways_talk_http2_over_post_quantum_tls() {
    let files = Files::new("chain");
    let (outer, secure) = files.outer(mirror().await, "", "").await;
    let (inner, plain) = files.inner(secure, "").await;
    for _ in 0..3 {
      let answer = talk(plain, GET).await;
      assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
      assert!(answer.contains("get /x http/1.1") && answer.contains("host: shop.test"));
      assert!(answer.contains("x-forwarded-proto: https"), "{answer}");
      assert!(
        !answer.contains("client-cert") && answer.contains("cookie: a=1"),
        "{answer}"
      );
    }
    let seen = &outer.status().tls[0];
    assert_eq!(
      (seen.connections, seen.post_quantum),
      (1, 1),
      "one for all requests"
    );
    let pool = inner.status().pools.remove(0).tls.expect("TLS");
    assert_eq!((pool.connections, pool.post_quantum), (1, 1));
    // The name in the certificate decides, not what a request claims.
    let other = talk(plain, &GET.replace("shop.test", "bank.test")).await;
    assert!(other.starts_with("HTTP/1.1 421"), "{other}");
  }

  /// A config for every computer names `[::]` too. Where there is no IPv6, the rest still opens.
  #[tokio::test]
  async fn starts_with_and_without_ipv6() {
    let files = Files::new("no-ipv6");
    files.sign("a", "shop.test");
    let config = r#"
      certificates = [{ name = "a", certificate = "DIR/a.pem", key = "DIR/a.key" }]
      listeners = [{ address = "[::]:0", tls = { certificates = ["a"] } }]
      [[virtual_servers]]
      name = "a"
      listen = ["127.0.0.1:0", "[::]:0"]
      routes = [{ path = "/", rules = [{ answer = { text = "here" } }] }]
    "#;
    let (gateway, _) = files.gateway(config).await;
    let addresses = gateway.addresses().await;
    let has_ipv6 = std::net::UdpSocket::bind("[::]:0").is_ok();
    assert_eq!(addresses.len(), if has_ipv6 { 2 } else { 1 });
    let mut ipv4 = addresses.iter().filter(|one| one.is_ipv4());
    let address = *ipv4.next().expect("an address of IPv4");
    let answer = talk(
      address,
      "GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(answer.ends_with("here"), "{answer}");
  }

  #[tokio::test]
  async fn a_client_certificate_reaches_the_backend() {
    let files = Files::new("client");
    files.sign("me", "me.test");
    let demand = r#", client_certificates = { authorities = "DIR/ca.pem" }"#;
    let (_outer, secure) = files.outer(mirror().await, demand, "").await;
    let mine = r#", certificate = "DIR/me.pem", key = "DIR/me.key""#;
    let (_inner, plain) = files.inner(secure, mine).await;
    let answer = talk(plain, GET).await;
    assert!(answer.contains("client-cert: :mii"), "{answer}");
    assert!(!answer.contains(":fake:"), "{answer}");
    let (_without, plain) = files.inner(secure, "").await;
    let answer = talk(plain, GET).await;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
  }

  #[tokio::test]
  async fn refuses_a_client_whose_certificate_was_revoked() {
    let files = Files::new("revoked");
    let list = |names: &[&str]| {
      let revoked = names.iter().map(|name| RevokedCertParams {
        serial_number: serial(name),
        revocation_time: date_time_ymd(2026, 1, 1),
        reason_code: None,
        invalidity_date: None,
      });
      let list = CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 1, 1),
        next_update: date_time_ymd(2100, 1, 1),
        crl_number: SerialNumber::from(1),
        issuing_distribution_point: None,
        revoked_certs: revoked.collect(),
        key_identifier_method: KeyIdMethod::Sha256,
      };
      let list = list.signed_by(&files.authority).expect("a list");
      fs::write(files.folder.join("list.pem"), list.pem().expect("PEM")).expect("a file");
    };
    for name in ["good", "bad"] {
      files.sign(name, "client.test");
    }
    list(&[]);
    let demand =
      r#", client_certificates = { authorities = "DIR/ca.pem", revoked = "DIR/list.pem" }"#;
    let (outer, secure) = files.outer(mirror().await, demand, "").await;
    let ask = async |name: &str| {
      let mine = format!(r#", certificate = "DIR/{name}.pem", key = "DIR/{name}.key""#);
      let (_inner, plain) = files.inner(secure, &mine).await;
      let answer = talk(plain, GET).await;
      answer.get(9..12).expect("a status").to_owned()
    };
    assert_eq!(
      (ask("good").await, ask("bad").await),
      ("200".into(), "200".into())
    );
    list(&["bad"]);
    outer.apply(outer.config()).await.expect("the new list");
    assert_eq!(
      (ask("good").await, ask("bad").await),
      ("200".into(), "502".into())
    );
  }

  #[tokio::test]
  async fn refuses_a_backend_that_nobody_we_trust_signed() {
    let files = Files::new("stranger");
    let (_outer, secure) = files.outer(mirror().await, "", "").await;
    let stranger = Files::new("stranger-ca");
    let (_inner, plain) = stranger.inner(secure, "").await;
    let answer = talk(plain, GET).await;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
  }

  #[tokio::test]
  async fn a_websocket_survives_a_new_certificate_and_ends_with_a_goodbye() {
    let files = Files::new("websocket");
    let (outer, secure) = files.outer(mirror().await, "", "").await;
    let (inner, plain) = files.inner(secure, "").await;
    let mut stream = TcpStream::connect(plain).await.expect("a connection");
    let ask = "GET /ws HTTP/1.1\r\nHost: shop.test\r\nConnection: Upgrade\r\n\
               Upgrade: websocket\r\nSec-WebSocket-Key: x\r\n\r\n";
    stream.write_all(ask.as_bytes()).await.expect("a write");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
      head.push(stream.read_u8().await.expect("a byte"));
    }
    assert!(head.starts_with(b"HTTP/1.1 101"));

    let frame = [0x81, 0x82, 0, 0, 0, 0, b'h', b'i'];
    let mut back = [0; 8];
    files.sign("shop", "new.test");
    outer
      .apply(outer.config())
      .await
      .expect("the new certificate");
    assert_eq!(outer.status().certificates[0].hosts, ["new.test"]);
    stream.write_all(&frame).await.expect("a write");
    stream.read_exact(&mut back).await.expect("the echo");
    assert_eq!(back, frame);
    // Somebody who was here before may skip the certificate, so ask as somebody new.
    let (_other, plain) = files.inner(secure, "").await;
    let refused = talk(plain, GET).await;
    assert!(
      refused.starts_with("HTTP/1.1 502"),
      "new connections see it: {refused}"
    );

    let stopping = tokio::spawn(async move { inner.stop().await });
    let mut goodbye = [0; 4];
    stream.read_exact(&mut goodbye).await.expect("a goodbye");
    assert_eq!(goodbye, [0x88, 2, 3, 0xe9]);
    drop(stream);
    timeout(5 * SECOND, stopping)
      .await
      .expect("in time")
      .expect("no panic");
  }

  /// A gRPC server that waits as long as the header `wait` says, in milliseconds.
  async fn grpc_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((stream, _)) = listener.accept().await {
        let service = service_fn(|request: Request<Incoming>| async move {
          let wait = request
            .headers()
            .get("wait")
            .and_then(|wait| wait.to_str().ok());
          let wait = wait.and_then(|wait| wait.parse().ok()).unwrap_or(0);
          sleep(Duration::from_millis(wait)).await;
          if request.headers().contains_key("reset") {
            return Err(h2::Error::from(h2::Reason::INTERNAL_ERROR));
          }
          assert_eq!(
            request.headers().get("te"),
            Some(&HeaderValue::from_static("trailers"))
          );
          let body = request
            .into_body()
            .collect()
            .await
            .expect("a body")
            .to_bytes();
          let mut trailers = HeaderMap::new();
          trailers.insert("grpc-status", HeaderValue::from_static("0"));
          let body = Full::new(body).with_trailers(async { Some(Ok(trailers)) });
          Ok(Response::new(body))
        });
        let connection = server::Builder::new(TokioExecutor::new());
        tokio::spawn(connection.serve_connection(TokioIo::new(stream), service));
      }
    });
    address
  }

  /// The gRPC status of a call, and what came back.
  async fn call(address: SocketAddr, headers: &[(&str, &str)]) -> (String, Bytes) {
    let stream = TcpStream::connect(address).await.expect("a connection");
    let (mut sender, connection) = client::handshake(TokioExecutor::new(), TokioIo::new(stream))
      .await
      .expect("HTTP/2");
    tokio::spawn(connection);
    let mut request = Request::post("http://a/service/method")
      .header("content-type", "application/grpc")
      .header("te", "trailers");
    for (name, value) in headers {
      request = request.header(*name, *value);
    }
    let request = request
      .body(Full::new(Bytes::from_static(b"hello")))
      .expect("one");
    let (head, body) = sender
      .send_request(request)
      .await
      .expect("an answer")
      .into_parts();
    assert_eq!(head.status, 200);
    let body = body.collect().await.expect("a body");
    let status = body.trailers().and_then(|all| all.get("grpc-status"));
    let status = status
      .or(head.headers.get("grpc-status"))
      .expect("a status");
    (status.to_str().expect("text").to_owned(), body.to_bytes())
  }

  #[tokio::test]
  async fn grpc_calls_keep_their_trailers_and_their_deadline() {
    let files = Files::new("grpc");
    let backend = grpc_backend().await;
    let config = |backend: SocketAddr| {
      format!(
        r#"
        [[listeners]]
        address = "127.0.0.1:0"
        http2 = true
        [[virtual_servers]]
        name = "v"
        listen = "127.0.0.1:0"
        routes = [{{ path = "/", pool = "p" }}]
        [[pools]]
        name = "p"
        servers = ["{backend}"]
        http2 = true
        "#
      )
    };
    let (_gateway, address) = files.gateway(&config(backend)).await;
    let (status, body) = call(address, &[]).await;
    assert_eq!((status.as_str(), &body[..]), ("0", b"hello".as_slice()));
    let start = std::time::Instant::now();
    let slow = call(address, &[("wait", "3000"), ("grpc-timeout", "100m")]).await;
    assert_eq!(slow.0, "4");
    assert!(start.elapsed() < SECOND);
    for _ in 0..5 {
      assert_eq!(call(address, &[("reset", "1")]).await.0, "14");
    }
    let still = call(address, &[]).await;
    assert_eq!(still.0, "0", "a client can't get a server paused");
    let nobody = "127.0.0.1:1".parse().expect("an address");
    let (_dead, address) = files.gateway(&config(nobody)).await;
    assert_eq!(call(address, &[]).await.0, "14");
  }
}
