//! The gateway between raw sockets, so that the tests see and send exact bytes.
#![cfg(test)]

mod tests {
  use std::net::SocketAddr;
  use std::time::{Duration, Instant};

  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::sync::{mpsc, oneshot};
  use tokio::time::{sleep, timeout};

  const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
  const LIMITS: &str = "connections = 100";
  const LONG: Duration = Duration::from_secs(10);

  /// A backend that gives every connection the same answer, and hands over what it received.
  async fn backend(answer: &'static str) -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    let (received, receiver) = mpsc::unbounded_channel();
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let received = received.clone();
        tokio::spawn(async move {
          let mut buffer = vec![0; 65536];
          while let Ok(count @ 1..) = stream.read(&mut buffer).await {
            let text = String::from_utf8_lossy(&buffer[..count]).into_owned();
            let start = text.starts_with("GET") || text.starts_with("POST");
            let _ = received.send(text);
            if start && stream.write_all(answer.as_bytes()).await.is_err() {
              break;
            }
          }
        });
      }
    });
    (address, receiver)
  }

  /// A gateway where `/api` goes to one backend without its prefix, and the rest to another.
  async fn gateway(
    api: SocketAddr,
    ui: SocketAddr,
    limits: &str,
  ) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let config = format!(
      r#"
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      hosts = ["example.com"]
      routes = [{{ path = "/api", pool = "api", strip_prefix = true }}, {{ path = "/", pool = "ui" }}]

      [[pools]]
      name = "api"
      servers = ["{api}"]

      [[pools]]
      name = "ui"
      servers = ["{ui}"]

      [limits]
      {limits}
      "#
    );
    let gateway = Gateway::start(Config::parse(&config).expect("a config"))
      .await
      .expect("a gateway");
    let address = gateway.addresses().await[0];
    let (stop, stopped) = oneshot::channel();
    let running = tokio::spawn(async move {
      let _ = stopped.await;
      gateway.stop().await;
    });
    (address, stop, running)
  }

  /// Sends bytes and reads until the gateway closes, or says nothing more for a while.
  async fn talk(address: SocketAddr, bytes: &str) -> String {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    stream.write_all(bytes.as_bytes()).await.expect("a write");
    read(&mut stream).await
  }

  async fn read(stream: &mut TcpStream) -> String {
    let mut all = Vec::new();
    let mut buffer = [0; 4096];
    while let Ok(Ok(count @ 1..)) =
      timeout(Duration::from_millis(400), stream.read(&mut buffer)).await
    {
      all.extend_from_slice(&buffer[..count]);
    }
    String::from_utf8_lossy(&all).into_owned()
  }

  const GET: &[u8] = b"GET / HTTP/1.1\r\nhost: example.com\r\n\r\n";

  fn status(answer: &str) -> &str {
    answer.get(9..12).unwrap_or("")
  }

  #[tokio::test]
  async fn sends_each_path_to_its_pool_and_strips_the_prefix() {
    let (api, mut api_got) = backend(OK).await;
    let (ui, mut ui_got) = backend(OK).await;
    let (address, _stop, _running) = gateway(api, ui, LIMITS).await;

    let answer = talk(
      address,
      "GET /api/users?a=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    assert_eq!(status(&answer), "200");
    assert!(answer.ends_with("\r\n\r\nok"), "{answer}");
    let got = api_got.recv().await.expect("a request");
    assert!(got.starts_with("GET /users?a=1 HTTP/1.1\r\n"), "{got}");
    assert!(got.contains("host: example.com\r\n"), "{got}");
    assert!(got.contains("x-forwarded-for: 127.0.0.1\r\n"), "{got}");

    talk(address, "GET /apix HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
    let got = ui_got.recv().await.expect("a request");
    assert!(got.starts_with("GET /apix HTTP/1.1\r\n"), "{got}");
  }

  #[tokio::test]
  async fn answers_itself_for_unknown_hosts_and_dead_backends() {
    let (ui, mut got) = backend(OK).await;
    let dead = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("a port")
      .local_addr()
      .expect("one");
    let (address, _stop, _running) = gateway(dead, ui, LIMITS).await;
    let unknown = talk(address, "GET / HTTP/1.1\r\nHost: other.com\r\n\r\n").await;
    assert_eq!(status(&unknown), "404");
    let dead = talk(address, "GET /api HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
    assert_eq!(status(&dead), "502");
    assert!(got.try_recv().is_err(), "nothing reaches the other backend");
  }

  /// Each of these is a known way to make two servers disagree on where a request ends or goes.
  /// The second request, `/smuggled`, must never reach a backend as a request of its own.
  #[tokio::test]
  async fn refuses_requests_that_can_be_read_in_two_ways() {
    let (ui, mut got) = backend(OK).await;
    let (address, _stop, _running) = gateway(ui, ui, LIMITS).await;
    let smuggled = "GET /smuggled HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let bad = [
      "Content-Length: 4\r\nContent-Length: 5\r\n\r\n",
      "Content-Length: +4\r\n\r\n",
      "Content-Length: 4, 5\r\n\r\n",
      "Transfer-Encoding: chunked, identity\r\n\r\n",
      "Transfer-Encoding: xchunked\r\n\r\n",
      "Transfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
      "X: 1\r\n Transfer-Encoding: chunked\r\n\r\n",
      "Host: evil.com\r\n\r\n",
    ];
    for headers in bad {
      let request = format!("POST / HTTP/1.1\r\nHost: example.com\r\n{headers}{smuggled}");
      let answer = talk(address, &request).await;
      assert_eq!(status(&answer), "400", "{headers:?} got {answer:?}");
      assert_eq!(
        answer.matches("HTTP/1.1 ").count(),
        1,
        "{headers:?} got two answers"
      );
      assert!(got.try_recv().is_err(), "{headers:?} reached the backend");
    }
    // The same request without the trick gets through, both parts of it.
    let good =
      format!("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n{smuggled}");
    assert_eq!(
      talk(address, &good).await.matches("HTTP/1.1 200").count(),
      2
    );
  }

  /// The standard allows an answer, if only the chunks count and the connection ends there
  /// (RFC 9112, section 6.1). `hyper` does that before our own code sees the request.
  #[tokio::test]
  async fn two_lengths_never_reach_a_backend_or_a_second_request() {
    let (ui, mut got) = backend(OK).await;
    let (address, _stop, _running) = gateway(ui, ui, LIMITS).await;
    for lengths in [
      "Transfer-Encoding: chunked\r\nContent-Length: 4",
      "Content-Length: 4\r\nTransfer-Encoding: chunked",
    ] {
      let request = format!(
        "POST / HTTP/1.1\r\nHost: example.com\r\n{lengths}\r\n\r\n0\r\n\r\n\
         GET /smuggled HTTP/1.1\r\nHost: example.com\r\n\r\n"
      );
      let answer = talk(address, &request).await;
      assert_eq!(
        answer.matches("HTTP/1.1 ").count(),
        1,
        "{lengths:?} got {answer:?}"
      );
      let mut seen = String::new();
      while let Ok(piece) = got.try_recv() {
        seen += &piece.to_lowercase();
      }
      assert!(!seen.contains("content-length"), "{seen}");
      assert!(!seen.contains("smuggled"), "{seen}");
    }
  }

  #[tokio::test]
  async fn refuses_paths_that_climb_out_of_a_route() {
    let (ui, mut got) = backend(OK).await;
    let (address, _stop, _running) = gateway(ui, ui, LIMITS).await;
    for path in ["/api/../admin", "/api/..%2fadmin", "/api/%2e%2e/admin"] {
      let answer = talk(
        address,
        &format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n"),
      )
      .await;
      assert_eq!(status(&answer), "400", "{path}");
    }
    assert!(got.try_recv().is_err());
  }

  #[tokio::test]
  async fn does_not_believe_the_client_about_itself() {
    let (ui, mut got) = backend(OK).await;
    let (address, _stop, _running) = gateway(ui, ui, LIMITS).await;
    let request = "GET / HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-For: 6.6.6.6\r\n\
                   Connection: x-secret\r\nX-Secret: 1\r\nUpgrade: h2c\r\n\r\n";
    talk(address, request).await;
    let got = got.recv().await.expect("a request").to_lowercase();
    assert!(got.contains("x-forwarded-for: 127.0.0.1\r\n"), "{got}");
    for gone in ["6.6.6.6", "x-secret", "upgrade", "connection:"] {
      assert!(!got.contains(gone), "{gone} in {got}");
    }
  }

  #[tokio::test]
  async fn a_body_passes_while_it_is_being_sent() {
    let (ui, mut got) = backend("HTTP/1.1 100 Continue\r\n\r\n").await;
    let (address, _stop, _running) = gateway(ui, ui, LIMITS).await;
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let head = "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\nfirst";
    stream.write_all(head.as_bytes()).await.expect("a write");
    let mut seen = String::new();
    while !seen.contains("first") {
      seen += &timeout(LONG, got.recv())
        .await
        .expect("in time")
        .expect("a piece");
    }
    assert!(!seen.contains("other"));
    stream.write_all(b"other").await.expect("a write");
    while !seen.contains("other") {
      seen += &timeout(LONG, got.recv())
        .await
        .expect("in time")
        .expect("a piece");
    }
  }

  #[tokio::test]
  async fn cuts_clients_that_send_their_head_too_slowly() {
    let (ui, _got) = backend(OK).await;
    let (address, _stop, _running) = gateway(ui, ui, "header_timeout_seconds = 1").await;
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    stream
      .write_all(b"GET / HTTP/1.1\r\nHost: ex")
      .await
      .expect("a write");
    let start = Instant::now();
    let mut rest = Vec::new();
    timeout(LONG, stream.read_to_end(&mut rest))
      .await
      .expect("the gateway closes")
      .ok();
    assert!(
      start.elapsed() >= Duration::from_millis(900),
      "not before the limit"
    );
  }

  #[tokio::test]
  async fn gives_up_on_a_silent_backend() {
    let (ui, _got) = backend("").await;
    let (address, _stop, _running) = gateway(ui, ui, "idle_timeout_seconds = 1").await;
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    stream
      .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
      .await
      .expect("a write");
    let mut buffer = [0; 1024];
    let count = timeout(LONG, stream.read(&mut buffer))
      .await
      .expect("in time")
      .expect("bytes");
    assert_eq!(status(&String::from_utf8_lossy(&buffer[..count])), "504");
  }

  #[tokio::test]
  async fn a_long_upload_is_fine_while_it_moves() {
    let (ui, _got) = backend("").await;
    let (address, _stop, _running) = gateway(ui, ui, "idle_timeout_seconds = 1").await;
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let head = "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100\r\n\r\n";
    stream.write_all(head.as_bytes()).await.expect("a write");
    let start = Instant::now();
    for _ in 0..6 {
      sleep(Duration::from_millis(400)).await;
      stream.write_all(b"x").await.expect("still open");
    }
    let mut buffer = [0; 1024];
    let count = timeout(LONG, stream.read(&mut buffer))
      .await
      .expect("in time")
      .expect("bytes");
    assert_eq!(status(&String::from_utf8_lossy(&buffer[..count])), "504");
    assert!(
      start.elapsed() > Duration::from_millis(3000),
      "only once it stopped moving"
    );
  }

  #[tokio::test]
  async fn cuts_an_answer_that_stops_in_the_middle() {
    let (ui, _got) = backend("HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nhalf").await;
    let (address, _stop, _running) = gateway(ui, ui, "idle_timeout_seconds = 1").await;
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    stream
      .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
      .await
      .expect("a write");
    let mut all = Vec::new();
    timeout(LONG, stream.read_to_end(&mut all))
      .await
      .expect("the gateway closes")
      .ok();
    assert!(
      String::from_utf8_lossy(&all).ends_with("half"),
      "what came is passed on"
    );
  }

  #[tokio::test]
  async fn more_connections_than_allowed_wait_their_turn() {
    let (ui, _got) = backend(OK).await;
    let (address, _stop, _running) = gateway(ui, ui, "connections = 1").await;
    let first = TcpStream::connect(address).await.expect("a connection");
    sleep(Duration::from_millis(100)).await;
    let mut second = TcpStream::connect(address).await.expect("a connection");
    second
      .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
      .await
      .expect("a write");
    assert_eq!(read(&mut second).await, "");
    drop(first);
    assert_eq!(status(&read(&mut second).await), "200");
  }

  #[tokio::test]
  async fn stopping_lets_an_open_request_finish() {
    let (ui, _got) = backend("").await;
    let (address, stop, running) = gateway(ui, ui, "idle_timeout_seconds = 1").await;
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    stream
      .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
      .await
      .expect("a write");
    sleep(Duration::from_millis(100)).await;
    stop.send(()).expect("still running");
    sleep(Duration::from_millis(100)).await;
    assert!(
      TcpStream::connect(address).await.is_err(),
      "no new connections"
    );
    let mut all = Vec::new();
    stream.read_to_end(&mut all).await.expect("an answer");
    assert_eq!(
      status(&String::from_utf8_lossy(&all)),
      "504",
      "the open one got its answer"
    );
    timeout(LONG, running)
      .await
      .expect("it ends")
      .expect("without a panic");
  }

  #[tokio::test]
  async fn a_client_that_pauses_when_the_gateway_stops_gets_one_more_answer() {
    let (api, _api_got) = backend(OK).await;
    let limits = "shutdown_timeout_seconds = 3";
    let (address, stop, running) = gateway(api, api, limits).await;
    let mut asks = TcpStream::connect(address).await.expect("a connection");
    let mut silent = TcpStream::connect(address).await.expect("a connection");
    for stream in [&mut asks, &mut silent] {
      stream.write_all(GET).await.expect("a write");
      let answer = read(stream).await;
      assert!(
        status(&answer) == "200" && !answer.contains("close"),
        "{answer}"
      );
    }
    let _ = stop.send(());
    tokio::time::sleep(Duration::from_millis(200)).await;
    asks.write_all(GET).await.expect("a write");
    let answer = read(&mut asks).await;
    assert_eq!(status(&answer), "200");
    assert!(answer.contains("connection: close"), "{answer}");
    timeout(Duration::from_secs(2), running)
      .await
      .expect("a silent client doesn't hold it for long")
      .expect("no panic");
  }

  #[tokio::test]
  async fn an_old_client_gets_no_chunks() {
    let (ui, _got) =
      backend("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n").await;
    let (address, _stop, _running) = gateway(ui, ui, LIMITS).await;
    let old = talk(address, "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n").await;
    assert!(
      old.starts_with("HTTP/1.0 200") && old.ends_with("\r\n\r\nok"),
      "{old}"
    );
    assert!(!old.to_lowercase().contains("transfer-encoding"), "{old}");
  }
}
