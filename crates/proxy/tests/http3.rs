//! HTTP/3 to clients, asked by the client half of the same libraries. `demos/step_6.py` does it with
//! other programs.
#![cfg(test)]

mod tests {
  use std::convert::Infallible;
  use std::fs;
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::Arc;
  use std::time::{Duration, Instant};

  use bytes::{Buf, Bytes};
  use h3::client::SendRequest;
  use h3::error::StreamError;
  use h3_quinn::OpenStreams;
  use http::{HeaderMap, Method, Request, Response, StatusCode};
  use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
  use hyper::body::{Frame, Incoming};
  use hyper::service::service_fn;
  use hyper_util::rt::{TokioExecutor, TokioIo};
  use limentin_authority::{Kind, create, revoke, sign};
  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use quinn::crypto::rustls::QuicClientConfig;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream, UdpSocket};
  use tokio::sync::mpsc;
  use tokio::time::{sleep, timeout};

  const SOON: Duration = Duration::from_secs(10);
  /// How long `/big` is, in pieces.
  const PIECES: usize = 400;
  const PIECE: usize = 16 * 1024;

  /// A folder with an authority, a certificate for shop.test and one for a client.
  struct Files(PathBuf);

  impl Files {
    fn new(test: &str) -> Self {
      let folder = std::env::temp_dir().join(format!("limentin-h3-{}-{test}", std::process::id()));
      let _ = fs::remove_dir_all(&folder);
      create(&folder, Kind::Classic).expect("an authority");
      sign(&folder, "shop", &["shop.test"]).expect("a certificate");
      sign(&folder, "me", &["me.test"]).expect("a certificate");
      Self(folder)
    }

    /// `more` goes before the listener, `listener` into it and `tls` into its TLS.
    async fn gateway(&self, more: &str, listener: &str, tls: &str) -> (Arc<Gateway>, SocketAddr) {
      let backend = backend().await;
      let text = format!(
        r#"
        {more}
        [[certificates]]
        name = "shop"
        certificate = "DIR/shop.pem"
        key = "DIR/shop.key"
        [[listeners]]
        address = "127.0.0.1:0"
        {listener}
        tls = {{ certificates = ["shop"] {tls} }}
        [[virtual_servers]]
        name = "v"
        listen = "127.0.0.1:0"
        rules = [
          {{ headers = {{ set = {{ "x-saw" = "${{version}} ${{tls.alpn}} ${{tls.post_quantum}} ${{tls.host}}" }} }} }},
          {{ headers = {{ set = {{ "x-client" = "${{client}}" }} }} }},
        ]
        routes = [{{ path = "/", pool = "p" }}]
        [[pools]]
        name = "p"
        servers = ["{backend}"]
        "#
      );
      let text = text.replace("DIR", &self.0.display().to_string());
      let gateway = Gateway::start(Config::parse(&text).expect("a config"));
      let gateway = gateway.await.expect("a gateway");
      let address = gateway.addresses().await[0];
      (gateway, address)
    }

    fn tls(&self, prove: bool) -> rustls::ClientConfig {
      let mut roots = rustls::RootCertStore::empty();
      let read = |name: &str| fs::read(self.0.join(name)).expect("a file");
      let certificate = |name: &str| {
        rustls::pki_types::pem::PemObject::from_pem_slice(&read(name)).expect("a certificate")
      };
      roots
        .add(certificate("authority.pem"))
        .expect("an authority");
      let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
      let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_root_certificates(roots);
      let mut config = if prove {
        let key = rustls::pki_types::pem::PemObject::from_pem_slice(&read("me.key"));
        builder
          .with_client_auth_cert(vec![certificate("me.pem")], key.expect("a key"))
          .expect("a certificate")
      } else {
        builder.with_no_client_auth()
      };
      config.alpn_protocols = vec![b"h3".to_vec()];
      config.enable_early_data = true;
      config
    }

    fn client(&self) -> Client {
      Client::new(self.tls(false))
    }
  }

  impl Drop for Files {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  type Body = BoxBody<Bytes, std::io::Error>;

  /// Answers with what it got. `/big` sends a lot, `/cut` breaks off, `/never` never answers.
  async fn respond(request: Request<Incoming>) -> Result<Response<Body>, std::io::Error> {
    match request.uri().path() {
      "/never" => std::future::pending().await,
      "/slow" => sleep(Duration::from_millis(500)).await,
      _ => {}
    }
    let pieces = match request.uri().path() {
      "/big" => PIECES,
      "/cut" => 3,
      _ => {
        let mut lines = format!("{} {}\n", request.method(), request.uri());
        for (name, value) in request.headers() {
          lines.push_str(&format!("{name}: {}\n", value.to_str().expect("text")));
        }
        let body = request.into_body().collect().await;
        let body = body.map_err(std::io::Error::other)?;
        let trailers = body.trailers().cloned().unwrap_or_default();
        lines.push_str(&format!("bytes: {}\n", body.to_bytes().len()));
        for (name, value) in &trailers {
          lines.push_str(&format!("trailer {name}: {value:?}\n"));
        }
        // They go back too.
        let answer = Full::new(Bytes::from(lines)).with_trailers(async move {
          (!trailers.is_empty()).then_some(Ok::<_, Infallible>(trailers))
        });
        return Ok(Response::new(answer.map_err(|e| match e {}).boxed()));
      }
    };
    let is_cut = pieces < PIECES;
    let (sender, receiver) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(1);
    tokio::spawn(async move {
      for number in 0..pieces {
        let byte = u8::try_from(number % 251).expect("small");
        let piece = Bytes::from(vec![byte; PIECE]);
        if sender.send(Ok(Frame::data(piece))).await.is_err() {
          return;
        }
        sleep(Duration::from_millis(1)).await;
      }
      if is_cut {
        let _ = sender.send(Err(std::io::Error::other("cut"))).await;
      }
    });
    let stream = futures(receiver);
    Ok(Response::new(BodyExt::boxed(StreamBody::new(stream))))
  }

  /// A channel as a stream.
  fn futures<T: Send + 'static>(
    receiver: mpsc::Receiver<T>,
  ) -> impl futures_core::Stream<Item = T> + Send + Sync {
    struct Channel<T>(mpsc::Receiver<T>);
    impl<T> futures_core::Stream for Channel<T> {
      type Item = T;
      fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
      ) -> std::task::Poll<Option<T>> {
        self.0.poll_recv(context)
      }
    }
    Channel(receiver)
  }

  async fn backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(async move {
          let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service_fn(respond))
            .await;
        });
      }
    });
    address
  }

  struct Client {
    endpoint: quinn::Endpoint,
  }

  /// An open connection. Dropping it closes it.
  struct Open {
    quic: quinn::Connection,
    http: SendRequest<OpenStreams, Bytes>,
  }

  struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
    trailers: Option<HeaderMap>,
  }

  impl Answer {
    fn text(&self) -> String {
      String::from_utf8_lossy(&self.body).into_owned()
    }
  }

  impl Client {
    fn new(tls: rustls::ClientConfig) -> Self {
      let crypto = QuicClientConfig::try_from(tls).expect("TLS 1.3");
      let any = "127.0.0.1:0".parse().expect("an address");
      let mut endpoint = quinn::Endpoint::client(any).expect("a socket");
      endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
      Self { endpoint }
    }

    async fn open(&self, address: SocketAddr) -> Result<Open, quinn::ConnectionError> {
      let connecting = self.endpoint.connect(address, "shop.test");
      let quic = timeout(SOON, connecting.expect("a connection")).await;
      Ok(speak(quic.expect("an answer in time")?).await)
    }
  }

  async fn speak(quic: quinn::Connection) -> Open {
    let connection = h3_quinn::Connection::new(quic.clone());
    let (mut driver, http) = h3::client::new(connection).await.expect("HTTP/3");
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    Open { quic, http }
  }

  impl Open {
    async fn send(
      &mut self,
      request: Request<()>,
      body: &[Bytes],
      trailers: Option<HeaderMap>,
    ) -> Result<Answer, StreamError> {
      let ask = async {
        let mut stream = self.http.send_request(request).await?;
        for piece in body {
          stream.send_data(piece.clone()).await?;
        }
        if let Some(trailers) = trailers {
          stream.send_trailers(trailers).await?;
        }
        stream.finish().await?;
        let (head, ()) = stream.recv_response().await?.into_parts();
        let mut body = Vec::new();
        while let Some(mut piece) = stream.recv_data().await? {
          body.extend_from_slice(&piece.copy_to_bytes(piece.remaining()));
        }
        Ok(Answer {
          status: head.status,
          headers: head.headers,
          body,
          trailers: stream.recv_trailers().await?,
        })
      };
      timeout(SOON, ask).await.expect("an answer in time")
    }

    async fn get(&mut self, path: &str) -> Result<Answer, StreamError> {
      self.send(get(path), &[], None).await
    }
  }

  fn get(path: &str) -> Request<()> {
    let request = Request::get(format!("https://shop.test{path}"));
    request.body(()).expect("a request")
  }

  fn post(path: &str) -> Request<()> {
    let mut request = get(path);
    *request.method_mut() = Method::POST;
    request
  }

  /// One request over TCP and TLS, as text.
  async fn over_tcp(files: &Files, address: SocketAddr) -> String {
    let mut tls = files.tls(false);
    tls.alpn_protocols.clear();
    let stream = TcpStream::connect(address).await.expect("a connection");
    let name = "shop.test".try_into().expect("a name");
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let mut stream = connector.connect(name, stream).await.expect("TLS");
    let ask = b"GET / HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n";
    stream.write_all(ask).await.expect("a write");
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer).await;
    answer
  }

  async fn metrics(gateway: &Gateway) -> String {
    let address = gateway.metrics_address().await.expect("metrics");
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let ask = b"GET /metrics HTTP/1.1\r\nHost: a\r\n\r\n";
    stream.write_all(ask).await.expect("a write");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.expect("an answer");
    answer
  }

  const METRICS: &str = "metrics = { listen = \"127.0.0.1:0\" }";

  /// Waits until the metrics have this line.
  async fn wait_for(gateway: &Gateway, line: &str) {
    let start = Instant::now();
    while !metrics(gateway)
      .await
      .lines()
      .any(|one| one.ends_with(line))
    {
      assert!(
        start.elapsed() < SOON,
        "no {line:?}: {}",
        metrics(gateway).await
      );
      sleep(Duration::from_millis(20)).await;
    }
  }

  #[tokio::test]
  async fn a_request_goes_the_same_way_as_over_tcp() {
    let files = Files::new("same");
    let (_gateway, address) = files.gateway("", "", "").await;
    let mut open = files.client().open(address).await.expect("a connection");
    let answer = open.get("/a?b=c").await.expect("an answer");
    let text = answer.text();
    assert_eq!(answer.status, 200);
    assert!(text.starts_with("GET /a?b=c\n"), "{text}");
    for line in [
      "x-saw: 3 h3 yes shop.test",
      "x-client: 127.0.0.1",
      "x-forwarded-proto: https",
      "host: shop.test",
      "bytes: 0",
    ] {
      assert!(text.contains(line), "no {line:?} in {text}");
    }
    // A backend must not have to guess whether there is a body.
    assert!(!text.contains("transfer-encoding"), "{text}");
    assert!(answer.headers.contains_key("date"));
    let length = answer.headers["content-length"].to_str().expect("text");
    assert_eq!(length, answer.body.len().to_string());

    let mut other = get("/");
    *other.uri_mut() = "https://other.test/".parse().expect("an address");
    let answer = open.send(other, &[], None).await.expect("an answer");
    assert_eq!(answer.status, StatusCode::MISDIRECTED_REQUEST);
  }

  #[tokio::test]
  async fn bodies_and_trailers_get_through_in_both_directions() {
    let files = Files::new("bodies");
    let (gateway, address) = files.gateway("", "", "").await;
    let mut config = gateway.config();
    config.pools[0].http2 = true;
    gateway.apply(config).await.expect("a config");
    let mut open = files.client().open(address).await.expect("a connection");
    let pieces = vec![Bytes::from(vec![7; 100_000]); 40];
    let mut trailers = HeaderMap::new();
    trailers.insert("x-sum", "42".parse().expect("a value"));
    let answer = open.send(post("/"), &pieces, Some(trailers)).await;
    let answer = answer.expect("an answer");
    assert_eq!(answer.trailers.expect("trailers")["x-sum"], "42");
    let text = String::from_utf8_lossy(&answer.body).into_owned();
    assert!(text.contains("bytes: 4000000"), "{text}");
    assert!(text.contains("trailer x-sum: \"42\""), "{text}");
    check_big(&open.get("/big").await.expect("an answer"));
  }

  fn check_big(answer: &Answer) {
    assert_eq!(answer.body.len(), PIECES * PIECE);
    let right = answer
      .body
      .chunks(PIECE)
      .enumerate()
      .all(|(number, piece)| piece.iter().all(|&byte| usize::from(byte) == number % 251));
    assert!(right, "the bytes are mixed up");
  }

  #[tokio::test]
  async fn clients_over_tcp_hear_of_it_only_where_it_works() {
    let files = Files::new("announce");
    let (gateway, address) = files.gateway("", "", "").await;
    let answer = over_tcp(&files, address).await;
    let line = format!("alt-svc: h3=\":{}\"; ma=86400", address.port());
    assert!(answer.contains(&line), "{answer}");
    assert!(gateway.status().tls[0].http3);

    let mut off = gateway.config();
    off.listeners[0].http3 = limentin_config::Http3::Off;
    gateway.apply(off).await.expect("a config");
    let answer = over_tcp(&files, address).await;
    assert!(!answer.contains("alt-svc"), "{answer}");
    let client = files.client();
    let answer = timeout(Duration::from_millis(500), client.open(address)).await;
    assert!(!matches!(answer, Ok(Ok(_))), "it still answers");

    let (_gateway, address) = files.gateway("", "http3_port = 443", "").await;
    let answer = over_tcp(&files, address).await;
    assert!(answer.contains("alt-svc: h3=\":443\""), "{answer}");
  }

  #[tokio::test]
  async fn a_taken_port_only_matters_to_those_who_asked() {
    let files = Files::new("taken");
    let taken = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
    let port = taken.local_addr().expect("an address").port();
    let (gateway, _) = files.gateway("", "", "").await;
    let mut config = gateway.config();
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    config.listeners[0].address = address;
    config.virtual_servers[0].listen = vec![address];
    let notes = gateway.apply(config.clone()).await.expect("a config");
    assert!(notes[0].contains("no HTTP/3"), "{notes:?}");
    assert!(!over_tcp(&files, address).await.contains("alt-svc"));

    config.listeners[0].http3 = limentin_config::Http3::On;
    let error = gateway.apply(config.clone()).await.expect_err("a refusal");
    assert!(error.contains("HTTP/3"), "{error}");
    drop(taken);
    gateway.apply(config).await.expect("a config");
    assert!(over_tcp(&files, address).await.contains("alt-svc"));
  }

  #[tokio::test]
  async fn a_download_survives_a_change_of_network() {
    let files = Files::new("move");
    let (gateway, address) = files.gateway(METRICS, "", "").await;
    let client = files.client();
    let mut open = client.open(address).await.expect("a connection");
    let first = client.endpoint.local_addr().expect("an address");
    let endpoint = client.endpoint.clone();
    let moving = async move {
      sleep(Duration::from_millis(60)).await;
      let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
      endpoint.rebind(socket).expect("a new network");
    };
    let (answer, ()) = tokio::join!(open.get("/big"), moving);
    check_big(&answer.expect("the whole answer"));
    assert_ne!(client.endpoint.local_addr().expect("an address"), first);
    open.get("/").await.expect("an answer");
    wait_for(&gateway, "http3_moves_total 1").await;
    wait_for(&gateway, "http3_connections_total 1").await;
  }

  #[tokio::test]
  async fn early_data_is_for_safe_requests() {
    let files = Files::new("early");
    let (gateway, address) = files.gateway(METRICS, "", ", early_data = true").await;
    let client = files.client();
    let mut open = client.open(address).await.expect("a connection");
    let first = open.get("/").await.expect("an answer").text();
    assert!(!first.contains("early-data"), "{first}");
    for (request, is_early) in [(get("/"), true), (post("/"), false)] {
      // The ticket comes after the handshake.
      sleep(Duration::from_millis(100)).await;
      let connecting = client.endpoint.connect(address, "shop.test");
      let connecting = connecting.expect("a connection");
      let (quic, accepted) = connecting.into_0rtt().expect("a ticket");
      let mut early = speak(quic).await;
      let answer = early.send(request, &[], None).await.expect("an answer");
      let text = answer.text();
      assert!(accepted.await, "the gateway refused early data");
      assert_eq!(text.contains("early-data: 1"), is_early, "{text}");
      assert!(text.contains("x-saw: 3 h3 yes shop.test"), "{text}");
    }
    wait_for(&gateway, "http3_early_requests_total 1").await;

    let (_gateway, address) = files.gateway("", "", "").await;
    let client = files.client();
    client.open(address).await.expect("a connection");
    sleep(Duration::from_millis(100)).await;
    let connecting = client.endpoint.connect(address, "shop.test");
    let early = connecting.expect("a connection").into_0rtt();
    assert!(early.is_err(), "nobody allowed early data");
  }

  #[tokio::test]
  async fn clients_prove_themselves_as_over_tcp() {
    let files = Files::new("mutual");
    let clients = r#", client_certificates = { authorities = "DIR/authority.pem", revoked = "DIR/revoked.pem" }"#;
    let (gateway, address) = files.gateway("", "", clients).await;
    let stranger = files.client().open(address).await;
    let refused = match stranger {
      Err(_) => true,
      // The client is ready before the gateway has looked at its certificate.
      Ok(mut open) => open.get("/").await.is_err(),
    };
    assert!(refused, "a client without a certificate got in");
    let client = Client::new(files.tls(true));
    let mut open = client.open(address).await.expect("a connection");
    let text = open.get("/").await.expect("an answer").text();
    assert!(text.contains("client-cert: :"), "{text}");

    revoke(&files.0, "me").expect("a list");
    gateway.apply(gateway.config()).await.expect("the new list");
    timeout(SOON, open.quic.closed())
      .await
      .expect("the end of the connection");
  }

  #[tokio::test]
  async fn a_listener_can_insist_on_post_quantum_keys() {
    let files = Files::new("quantum");
    let tls = r#", min_version = "1.3", post_quantum = "required""#;
    let (gateway, address) = files.gateway("", "", tls).await;
    files.client().open(address).await.expect("a connection");
    let mut classic = files.tls(false);
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
      .kx_groups
      .retain(|group| group.name() == rustls::NamedGroup::X25519);
    classic = {
      let mut roots = rustls::RootCertStore::empty();
      let pem = fs::read(files.0.join("authority.pem")).expect("a file");
      let authority = rustls::pki_types::pem::PemObject::from_pem_slice(&pem).expect("PEM");
      roots.add(authority).expect("an authority");
      let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
      config.alpn_protocols = classic.alpn_protocols;
      config
    };
    let classic = Client::new(classic);
    assert!(classic.open(address).await.is_err(), "it got in");
    let tls = &gateway.status().tls[0];
    assert_eq!((tls.connections, tls.post_quantum), (1, 1));

    // The same client where it is only preferred.
    let (gateway, address) = files.gateway("", "", "").await;
    classic.open(address).await.expect("a connection");
    sleep(Duration::from_millis(50)).await;
    let tls = &gateway.status().tls[0];
    assert_eq!((tls.connections, tls.post_quantum), (1, 0));
  }

  #[tokio::test]
  async fn one_client_gets_only_so_many_connections() {
    let files = Files::new("many");
    let more = format!("{METRICS}\n[quic]\nconnections_per_client = 2");
    let (gateway, address) = files.gateway(&more, "", "").await;
    let client = files.client();
    let first = client.open(address).await.expect("a connection");
    let _second = client.open(address).await.expect("a connection");
    wait_for(&gateway, "http3_connections_active 2").await;
    let third = client.open(address).await;
    assert!(third.is_err(), "it got a third one");
    wait_for(&gateway, "http3_connections_refused_total 1").await;
    first.quic.close(0_u32.into(), b"");
    wait_for(&gateway, "http3_connections_active 1").await;
    client.open(address).await.expect("its place is free again");
  }

  #[tokio::test]
  async fn every_address_can_be_checked_first() {
    let files = Files::new("check");
    let more = format!("{METRICS}\n[quic]\naddress_check = \"always\"");
    let (gateway, address) = files.gateway(&more, "", "").await;
    let mut open = files.client().open(address).await.expect("a connection");
    assert_eq!(open.get("/").await.expect("an answer").status, 200);
    wait_for(&gateway, "http3_addresses_checked_total 1").await;
  }

  /// Passes datagrams on, and keeps the first one of the gateway.
  async fn relay(gateway: SocketAddr) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
    let address = socket.local_addr().expect("an address");
    let task = tokio::spawn(async move {
      let mut client = None;
      let mut first = Vec::new();
      let mut bytes = vec![0; 65_536];
      let mut answers = 0;
      while answers < 10 {
        let next = timeout(Duration::from_secs(2), socket.recv_from(&mut bytes)).await;
        let Ok(Ok((length, from))) = next else { break };
        if from == gateway {
          answers += 1;
          if first.is_empty() {
            first = bytes[..length].to_vec();
          }
          let to = client.expect("a client");
          socket.send_to(&bytes[..length], to).await.expect("sent");
        } else {
          client = Some(from);
          socket
            .send_to(&bytes[..length], gateway)
            .await
            .expect("sent");
        }
      }
      first
    });
    (address, task)
  }

  #[tokio::test]
  async fn connection_ids_name_the_gateway() {
    let files = Files::new("id");
    let more = "[quic]\nserver_id = \"0a0b0c\"\nserver_id_rotation = 1";
    let (_gateway, address) = files.gateway(more, "", "").await;
    let (relay, first) = relay(address).await;
    let mut open = files.client().open(relay).await.expect("a connection");
    open.get("/").await.expect("an answer");
    drop(open);
    // A long header: one byte, the version, and both ids with their lengths.
    let first = first.await.expect("a packet");
    let start = 6 + usize::from(first[5]);
    let id = &first[start + 1..][..usize::from(first[start])];
    assert_eq!(id.len(), 12);
    assert_eq!(id[..4], [0b0010_1011, 10, 11, 12]);
  }

  #[tokio::test]
  async fn an_answer_that_breaks_off_is_an_error() {
    let files = Files::new("cut");
    let (_gateway, address) = files.gateway("", "", "").await;
    let mut open = files.client().open(address).await.expect("a connection");
    assert!(open.get("/cut").await.is_err(), "it looks complete");
    assert_eq!(open.get("/").await.expect("an answer").status, 200);
  }

  #[tokio::test]
  async fn a_client_that_loses_interest_frees_the_backend() {
    let files = Files::new("cancel");
    let (gateway, address) = files.gateway("", "", "").await;
    let mut open = files.client().open(address).await.expect("a connection");
    let mut stream = open.http.send_request(get("/never")).await.expect("sent");
    stream.finish().await.expect("sent");
    let active = || gateway.status().virtual_servers[0].active;
    let wait = async |number: usize| {
      let start = Instant::now();
      while active() != number {
        assert!(start.elapsed() < SOON, "{} are active", active());
        sleep(Duration::from_millis(5)).await;
      }
    };
    wait(1).await;
    stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    wait(0).await;
    assert_eq!(open.get("/").await.expect("an answer").status, 200);
  }

  #[tokio::test]
  async fn open_requests_finish_when_the_gateway_stops() {
    let files = Files::new("stop");
    let (gateway, address) = files.gateway("", "", "").await;
    let client = files.client();
    let mut open = client.open(address).await.expect("a connection");
    let mut idle = client.open(address).await.expect("a connection");
    idle.get("/").await.expect("an answer");
    let stop = async {
      sleep(Duration::from_millis(100)).await;
      let start = Instant::now();
      gateway.stop().await;
      start.elapsed()
    };
    let (answer, took) = tokio::join!(open.get("/slow"), stop);
    assert_eq!(answer.expect("the answer").status, 200);
    assert!(took < Duration::from_secs(5), "it took {took:?}");
    assert!(idle.get("/").await.is_err(), "it still answers");
  }

  #[tokio::test]
  async fn a_head_has_a_limit() {
    let files = Files::new("head");
    let (_gateway, address) = files.gateway("", "", "").await;
    let client = files.client();
    let mut open = client.open(address).await.expect("a connection");
    // Our own client keeps to the limit that the gateway names.
    let with = |length: usize| head(&[&PLAIN[..], &[("x-long", &"a".repeat(length))]].concat());
    let answer = raw(&open, &with(20_000)).await.expect("an answer");
    assert!(answer.windows(6).any(|part| part == b"x-long"));
    let answer = raw(&open, &with(70_000)).await.expect("an answer");
    let answer = String::from_utf8_lossy(&answer).into_owned();
    // The status is a number, or packed in 5 bits for each digit.
    assert!(answer.len() < 30 && !answer.contains("x-long"), "{answer}");
    let error = raw(&open, &with(400_000)).await.expect_err("a refusal");
    assert!(!error.contains("connection lost"), "{error}");
    assert_eq!(open.get("/").await.expect("an answer").status, 200);
  }

  /// A variable-length number of QUIC, always with four bytes.
  fn number(number: usize) -> [u8; 4] {
    (u32::try_from(number).expect("small") | 0x8000_0000).to_be_bytes()
  }

  fn frame(kind: u8, content: &[u8]) -> Vec<u8> {
    [&[kind], number(content.len()).as_slice(), content].concat()
  }

  /// A head without any compression.
  fn head(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut content = vec![0, 0];
    let mut put = |first: u8, bits: u32, text: &str| {
      let most = (1_usize << bits) - 1;
      let length = text.len();
      if length < most {
        content.push(first | u8::try_from(length).expect("small"));
      } else {
        content.push(first | u8::try_from(most).expect("small"));
        let mut rest = length - most;
        while rest >= 128 {
          content.push(u8::try_from(rest % 128 + 128).expect("small"));
          rest /= 128;
        }
        content.push(u8::try_from(rest).expect("small"));
      }
      content.extend_from_slice(text.as_bytes());
    };
    for (name, value) in fields {
      put(0b0010_0000, 3, name);
      put(0, 7, value);
    }
    frame(1, &content)
  }

  const PLAIN: [(&str, &str); 4] = [
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "shop.test"),
    (":path", "/"),
  ];

  /// Sends bytes as a request, and returns the whole answer or the error of the stream.
  async fn raw(open: &Open, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let (mut send, mut receive) = open.quic.open_bi().await.map_err(|e| e.to_string())?;
    // An early answer may stop it.
    let _ = send.write_all(bytes).await;
    let _ = send.finish();
    let answer = timeout(SOON, receive.read_to_end(1_000_000)).await;
    answer
      .expect("an answer in time")
      .map_err(|error| error.to_string())
  }

  #[tokio::test]
  async fn a_malformed_request_ends_alone() {
    let files = Files::new("malformed");
    let (_gateway, address) = files.gateway("", "", "").await;
    let client = files.client();
    let mut open = client.open(address).await.expect("a connection");
    let with = |more: &[(&str, &str)]| head(&[&PLAIN, more].concat());
    let good = [with(&[("content-length", "3")]), frame(0, b"abc")].concat();
    let answer = raw(&open, &good).await.expect("an answer");
    assert!(answer.windows(8).any(|part| part == b"bytes: 3"));

    let short = [with(&[("content-length", "4")]), frame(0, b"abc")].concat();
    let long = [with(&[("content-length", "2")]), frame(0, b"abc")].concat();
    for (what, bytes) in [
      ("a body that is too short", short),
      ("a body that is too long", long),
      ("a chunked body", with(&[("transfer-encoding", "chunked")])),
      ("a header of HTTP/1", with(&[("connection", "close")])),
      ("capitals", with(&[("X-Big", "1")])),
      ("no path", head(&PLAIN[..3])),
      ("two hosts", with(&[("host", "other.test")])),
      ("nothing", Vec::new()),
    ] {
      match raw(&open, &bytes).await {
        Err(error) => assert!(!error.contains("connection lost"), "{what}: {error}"),
        // A backend that is told too much or too little never gives a good answer.
        Ok(answer) => assert!(
          !answer.windows(5).any(|part| part == b"bytes"),
          "{what} got through: {:?}",
          String::from_utf8_lossy(&answer)
        ),
      }
      assert_eq!(open.get("/").await.expect(what).status, 200);
    }
  }

  #[tokio::test]
  async fn frames_in_the_wrong_place_end_the_connection() {
    let files = Files::new("frames");
    let (_gateway, address) = files.gateway("", "", "").await;
    let client = files.client();
    for (what, bytes) in [
      ("a body without a head", frame(0, b"abc")),
      ("settings in a request", frame(4, &[])),
      ("a head cut in the middle", head(&PLAIN)[..9].to_vec()),
      ("a head of noise", frame(1, &[0xff; 40])),
    ] {
      let open = client.open(address).await.expect("a connection");
      assert!(raw(&open, &bytes).await.is_err(), "{what} got through");
      let mut next = client.open(address).await.expect("a connection");
      assert_eq!(next.get("/").await.expect(what).status, 200);
    }
  }

  #[tokio::test]
  async fn noise_on_the_port_harms_nobody() {
    let files = Files::new("noise");
    let (_gateway, address) = files.gateway("", "", "").await;
    let client = files.client();
    let mut open = client.open(address).await.expect("a connection");
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
    for round in 0..2000_usize {
      let length = [0, 1, 20, 1200][round % 4];
      let mut bytes: Vec<u8> = (0..length)
        .map(|at| u8::try_from((at * 31 + round * 7) % 256).expect("a byte"))
        .collect();
      if let Some(start) = bytes.first_chunk_mut::<5>().filter(|_| round % 8 > 3) {
        // The start of a handshake with version 1.
        *start = [0xc3, 0, 0, 0, 1];
      }
      socket.send_to(&bytes, address).await.expect("sent");
    }
    assert_eq!(open.get("/").await.expect("an answer").status, 200);
    client.open(address).await.expect("a connection");
  }

  #[tokio::test]
  async fn a_debug_folder_gets_a_file_for_each_connection() {
    let files = Files::new("traces");
    let more = "[quic]\ndebug_folder = \"DIR/traces\"";
    let (gateway, address) = files.gateway(more, "", "").await;
    let mut open = files.client().open(address).await.expect("a connection");
    open.get("/").await.expect("an answer");
    drop(open);
    gateway.stop().await;
    sleep(Duration::from_millis(300)).await;
    let all: Vec<_> = fs::read_dir(files.0.join("traces"))
      .expect("a folder")
      .collect();
    assert_eq!(all.len(), 1);
    let text = fs::read_to_string(all[0].as_ref().expect("a file").path()).expect("text");
    assert!(text.contains("qlog_version") && text.contains("packet_sent"));
  }
}
