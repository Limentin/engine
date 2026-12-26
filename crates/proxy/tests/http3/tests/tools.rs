//! A gateway with a certificate, a backend that shows what it gets, and a client for HTTP/3.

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
use limentin_authority::{Kind, create, sign};
use limentin_config::Config;
use limentin_proxy::Gateway;
use quinn::crypto::rustls::QuicClientConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

pub const SOON: Duration = Duration::from_secs(10);
/// How long `/big` is, in pieces.
pub const PIECES: usize = 400;
pub const PIECE: usize = 16 * 1024;

/// A folder with an authority, a certificate for shop.test and one for a client.
pub struct Files(pub PathBuf);

impl Files {
  pub fn new(test: &str) -> Self {
    let folder = std::env::temp_dir().join(format!("limentin-h3-{}-{test}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    create(&folder, Kind::Classic).expect("an authority");
    sign(&folder, "shop", &["shop.test"]).expect("a certificate");
    sign(&folder, "me", &["me.test"]).expect("a certificate");
    Self(folder)
  }

  /// `more` goes before the listener, `listener` into it and `tls` into its TLS.
  pub async fn gateway(&self, more: &str, listener: &str, tls: &str) -> (Arc<Gateway>, SocketAddr) {
    let pool = format!("servers = [\"{}\"]", backend().await);
    self.gateway_to(&pool, more, listener, tls).await
  }

  /// The same with the lines of its pool.
  pub async fn gateway_to(
    &self,
    pool: &str,
    more: &str,
    listener: &str,
    tls: &str,
  ) -> (Arc<Gateway>, SocketAddr) {
    let any = "127.0.0.1:0".parse().expect("an address");
    let text = self.config(any, pool, more, listener, tls);
    let gateway = Gateway::start(Config::parse(&text).expect("a config"));
    let gateway = gateway.await.expect("a gateway");
    let address = gateway.addresses().await[0];
    (gateway, address)
  }

  pub fn config(
    &self,
    address: SocketAddr,
    pool: &str,
    more: &str,
    listener: &str,
    tls: &str,
  ) -> String {
    let text = format!(
      r#"
      {more}
      [[certificates]]
      name = "shop"
      certificate = "DIR/shop.pem"
      key = "DIR/shop.key"
      [[listeners]]
      address = "{address}"
      {listener}
      tls = {{ certificates = ["shop"] {tls} }}
      [[virtual_servers]]
      name = "v"
      listen = "{address}"
      rules = [
        {{ headers = {{ set = {{ "x-saw" = "${{version}} ${{tls.alpn}} ${{tls.post_quantum}} ${{tls.host}}" }} }} }},
        {{ headers = {{ set = {{ "x-client" = "${{client}}" }} }} }},
      ]
      routes = [{{ path = "/", pool = "p" }}]
      [[pools]]
      name = "p"
      {pool}
      "#
    );
    text.replace("DIR", &self.0.display().to_string())
  }

  pub fn tls(&self, prove: bool) -> rustls::ClientConfig {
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

  pub fn client(&self) -> Client {
    Client::new(self.tls(false))
  }
}

impl Drop for Files {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

pub type Body = BoxBody<Bytes, std::io::Error>;

/// Answers with what it got. `/big` sends a lot, `/cut` breaks off, `/never` never answers.
pub async fn respond(request: Request<Incoming>) -> Result<Response<Body>, std::io::Error> {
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
pub fn futures<T: Send + 'static>(
  receiver: mpsc::Receiver<T>,
) -> impl futures_core::Stream<Item = T> + Send + Sync {
  pub struct Channel<T>(mpsc::Receiver<T>);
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

pub async fn backend() -> SocketAddr {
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

pub struct Client {
  pub endpoint: quinn::Endpoint,
}

/// An open connection. Dropping it closes it.
pub struct Open {
  pub quic: quinn::Connection,
  pub http: SendRequest<OpenStreams, Bytes>,
}

pub struct Answer {
  pub status: StatusCode,
  pub headers: HeaderMap,
  pub body: Vec<u8>,
  pub trailers: Option<HeaderMap>,
}

impl Answer {
  pub fn text(&self) -> String {
    String::from_utf8_lossy(&self.body).into_owned()
  }
}

impl Client {
  pub fn new(tls: rustls::ClientConfig) -> Self {
    let crypto = QuicClientConfig::try_from(tls).expect("TLS 1.3");
    let any = "127.0.0.1:0".parse().expect("an address");
    let mut endpoint = quinn::Endpoint::client(any).expect("a socket");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    Self { endpoint }
  }

  pub async fn open(&self, address: SocketAddr) -> Result<Open, quinn::ConnectionError> {
    let connecting = self.endpoint.connect(address, "shop.test");
    let quic = timeout(SOON, connecting.expect("a connection")).await;
    Ok(speak(quic.expect("an answer in time")?).await)
  }
}

pub async fn speak(quic: quinn::Connection) -> Open {
  let connection = h3_quinn::Connection::new(quic.clone());
  let (mut driver, http) = h3::client::new(connection).await.expect("HTTP/3");
  tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
  Open { quic, http }
}

impl Open {
  /// The same connection once more, for requests at the same time.
  pub fn again(&self) -> Self {
    Self {
      quic: self.quic.clone(),
      http: self.http.clone(),
    }
  }

  pub async fn send(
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

  pub async fn get(&mut self, path: &str) -> Result<Answer, StreamError> {
    self.send(get(path), &[], None).await
  }
}

pub fn get(path: &str) -> Request<()> {
  let request = Request::get(format!("https://shop.test{path}"));
  request.body(()).expect("a request")
}

pub fn post(path: &str) -> Request<()> {
  let mut request = get(path);
  *request.method_mut() = Method::POST;
  request
}

/// One request over TCP and TLS, as text.
pub async fn over_tcp(files: &Files, address: SocketAddr) -> String {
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

pub async fn metrics(gateway: &Gateway) -> String {
  let address = gateway.metrics_address().await.expect("metrics");
  let mut stream = TcpStream::connect(address).await.expect("a connection");
  let ask = b"GET /metrics HTTP/1.1\r\nHost: a\r\n\r\n";
  stream.write_all(ask).await.expect("a write");
  let mut answer = String::new();
  stream.read_to_string(&mut answer).await.expect("an answer");
  answer
}

pub const METRICS: &str = "metrics = { listen = \"127.0.0.1:0\" }";

/// Waits until the metrics have this line.
pub async fn wait_for(gateway: &Gateway, line: &str) {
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

/// A port that is taken for UDP and free for TCP. It is below those that the system gives to others,
/// so that no test beside this one gets it.
pub async fn quiet_port() -> (UdpSocket, u16) {
  loop {
    let port = fastrand::u16(20_000..30_000);
    let is_free = TcpListener::bind(("127.0.0.1", port)).await.is_ok();
    if let Ok(socket) = UdpSocket::bind(("127.0.0.1", port)).await
      && is_free
    {
      return (socket, port);
    }
  }
}

pub fn check_big(answer: &Answer) {
  assert_eq!(answer.body.len(), PIECES * PIECE);
  let right = answer
    .body
    .chunks(PIECE)
    .enumerate()
    .all(|(number, piece)| piece.iter().all(|&byte| usize::from(byte) == number % 251));
  assert!(right, "the bytes are mixed up");
}
