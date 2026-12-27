//! Several servers behind a real gateway: retries, caps, client addresses and changes of the
//! config while requests run.
#![cfg(test)]

mod tests {
  use std::net::SocketAddr;
  use std::sync::Arc;
  use std::time::Duration;

  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream, UnixListener};
  use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
  use tokio::time::{sleep, timeout};

  const GET: &str = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";

  /// Reads one request per connection, waits, answers and closes. Returns what it received.
  async fn backend(
    status: &'static str,
    body: &'static str,
    wait: Duration,
  ) -> (SocketAddr, UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    let (sender, receiver) = unbounded_channel();
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let sender = sender.clone();
        tokio::spawn(async move {
          let mut text = String::new();
          let mut buffer = [0; 4096];
          while !text.contains("\r\n\r\n") {
            let count = stream.read(&mut buffer).await.unwrap_or(0);
            if count == 0 {
              return;
            }
            text.push_str(&String::from_utf8_lossy(&buffer[..count]));
          }
          let _ = sender.send(text);
          sleep(wait).await;
          let length = body.len();
          let answer = format!(
            "HTTP/1.1 {status}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}"
          );
          let _ = stream.write_all(answer.as_bytes()).await;
        });
      }
    });
    (address, receiver)
  }

  /// An address where nobody listens.
  async fn nobody() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    listener.local_addr().expect("an address")
  }

  fn config(listen: &str, server: &str, pool: &str, rest: &str) -> Config {
    let text = format!(
      "{rest}\n[[virtual_servers]]\nname = \"web\"\nlisten = {listen}\n\
       routes = [{{ path = \"/\", pool = \"p\" }}]\n{server}\n[[pools]]\nname = \"p\"\n{pool}\n"
    );
    Config::parse(&text).expect("a config")
  }

  async fn gateway(server: &str, pool: &str, rest: &str) -> (Arc<Gateway>, SocketAddr) {
    let gateway = Gateway::start(config("\"127.0.0.1:0\"", server, pool, rest))
      .await
      .expect("a gateway");
    let address = gateway.addresses().await[0];
    (gateway, address)
  }

  async fn talk(address: SocketAddr, bytes: &str) -> String {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    stream.write_all(bytes.as_bytes()).await.expect("a write");
    let mut all = Vec::new();
    let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut all)).await;
    String::from_utf8_lossy(&all).into_owned()
  }

  fn status(answer: &str) -> &str {
    answer.get(9..12).unwrap_or("")
  }

  #[tokio::test]
  async fn a_dead_server_costs_no_request() {
    let (good, _got) = backend("200 OK", "ok", Duration::ZERO).await;
    let dead = nobody().await;
    let (_gateway, address) = gateway("", &format!("servers = [\"{dead}\", \"{good}\"]"), "").await;
    for _ in 0..10 {
      assert_eq!(status(&talk(address, GET).await), "200");
      // Nothing was sent yet, so this holds for a POST too.
      let post = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";
      assert_eq!(status(&talk(address, post).await), "200");
    }
  }

  #[tokio::test]
  async fn a_server_can_be_behind_a_unix_socket() {
    let path = std::env::temp_dir().join(format!("lim-pool-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("a socket");
    let task = tokio::spawn(async move {
      let (mut stream, _) = listener.accept().await.expect("the gateway");
      let mut got = [0; 4096];
      let count = stream.read(&mut got).await.expect("a request");
      let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi";
      stream.write_all(answer).await.expect("a write");
      String::from_utf8_lossy(&got[..count]).into_owned()
    });
    let dead = path.with_extension("dead");
    let pool = format!(
      "servers = [\"unix:{}\", \"unix:{}\"]\nretry = {{ attempts = 2 }}",
      dead.display(),
      path.display()
    );
    let (_gateway, address) = gateway("", &pool, "").await;
    let answer = talk(address, GET).await;
    assert!(
      status(&answer) == "200" && answer.ends_with("hi"),
      "{answer}"
    );
    let request = task.await.expect("a request");
    assert!(request.starts_with("GET / HTTP/1.1\r\n"), "{request}");
    std::fs::remove_file(&path).expect("it is ours");
  }

  #[tokio::test]
  async fn a_lonely_server_is_asked_again_when_the_config_says_so() {
    let (bad, mut got) = backend("503 Busy", "busy", Duration::ZERO).await;
    for (again, count) in [("false", 1), ("true", 4)] {
      let pool = format!(
        "servers = [\"{bad}\"]\n\
         retry = {{ attempts = 4, statuses = [503], again = {again}, pause_ms = 20 }}"
      );
      let (_gateway, address) = gateway("", &pool, "").await;
      let start = std::time::Instant::now();
      assert_eq!(status(&talk(address, GET).await), "503");
      let asked = std::iter::from_fn(|| got.try_recv().ok()).count();
      assert_eq!(asked, count);
      // 20, 40 and 80 ms, or at least three quarters of it.
      let pauses = start.elapsed() >= Duration::from_millis(105);
      assert_eq!(pauses, count > 1, "{:?}", start.elapsed());
    }
  }

  #[tokio::test]
  async fn answers_have_to_begin_in_time() {
    let (slow, mut got) = backend("200 OK", "ok", Duration::from_millis(300)).await;
    let ask = async |timeouts: &str, retry: &str| {
      let pool = format!("servers = [\"{slow}\"]\nretry = {{ again = true {retry} }}");
      let server = format!("rules = [{{ timeouts = {{ {timeouts} }} }}]");
      let (_gateway, address) = gateway(&server, &pool, "").await;
      status(&talk(address, GET).await).to_owned()
    };
    assert_eq!(ask("answer_ms = 3000, try_ms = 2000", "").await, "200");
    assert_eq!(ask("answer_ms = 100", "").await, "504");
    while got.try_recv().is_ok() {}
    assert_eq!(ask("try_ms = 100", "").await, "504");
    sleep(Duration::from_millis(300)).await;
    let asked = std::iter::from_fn(|| got.try_recv().ok()).count();
    assert_eq!(asked, 1, "silence isn't among the reasons to try again");
    let retry = ", attempts = 3, statuses = [504]";
    assert_eq!(ask("try_ms = 100", retry).await, "504");
    let asked = std::iter::from_fn(|| got.try_recv().ok()).count();
    assert_eq!(asked, 3);
    // Altogether it may not take longer than this.
    let start = std::time::Instant::now();
    assert_eq!(ask("try_ms = 100, answer_ms = 150", retry).await, "504");
    assert!(start.elapsed() < Duration::from_millis(280));
  }

  #[tokio::test]
  async fn a_random_split_follows_its_weights_and_stays_the_same_for_one_request() {
    let (one, mut one_got) = backend("200 OK", "one", Duration::ZERO).await;
    let (two, mut two_got) = backend("200 OK", "two", Duration::ZERO).await;
    let rest = format!(
      "[[splits]]\nname = \"s\"\nby = \"${{random}}\"\n\
       parts = [{{ value = \"1\", weight = 3 }}, {{ value = \"2\", weight = 1 }}, \
       {{ value = \"3\", weight = 0 }}]\n\
       [[pools]]\nname = \"two\"\nservers = [\"{two}\"]"
    );
    let server = "rules = [
      { when = \"split.s == '1'\", pool = 'p' },
      { when = \"split.s == '2'\", pool = 'two' },
      { when = \"split.s not in ['1', '2']\", answer = { status = 500 } },
    ]";
    let (_gateway, address) = gateway(server, &format!("servers = [\"{one}\"]"), &rest).await;
    for _ in 0..400 {
      assert_eq!(status(&talk(address, GET).await), "200");
    }
    let count =
      |got: &mut UnboundedReceiver<String>| std::iter::from_fn(|| got.try_recv().ok()).count();
    let (one, two) = (count(&mut one_got), count(&mut two_got));
    assert_eq!(one + two, 400);
    assert!((60..140).contains(&two), "{two}");
  }

  #[tokio::test]
  async fn only_what_may_be_repeated_is_sent_again() {
    let (bad, mut bad_got) = backend("503 Busy", "busy", Duration::ZERO).await;
    let (good, mut good_got) = backend("200 OK", "ok", Duration::ZERO).await;
    let pool = format!(
      "servers = [{{ address = \"{bad}\", group = 0 }}, {{ address = \"{good}\", group = 1 }}]\n\
       min_available = 1\nretry = {{ statuses = [503] }}"
    );
    let (_gateway, address) = gateway("", &pool, "").await;
    let post = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    assert_eq!(status(&talk(address, post).await), "503");
    assert!(bad_got.try_recv().is_ok());
    assert!(good_got.try_recv().is_err(), "the POST went out twice");
    assert_eq!(status(&talk(address, GET).await), "200");
    assert!(bad_got.try_recv().is_ok() && good_got.try_recv().is_ok());
  }

  #[tokio::test]
  async fn names_the_client_that_a_trusted_proxy_names() {
    let (server, mut got) = backend("200 OK", "ok", Duration::ZERO).await;
    let pool = format!("servers = [\"{server}\"]\nsend_proxy_protocol = \"v1\"");
    let rest = "trusted_proxies = [\"127.0.0.0/8\"]\n\
                listeners = [{ address = \"127.0.0.1:0\", proxy_protocol = true }]";
    let (_gateway, address) = gateway("", &pool, rest).await;
    let first = format!("PROXY TCP4 192.0.2.7 192.0.2.1 5555 80\r\n{GET}");
    assert_eq!(status(&talk(address, &first).await), "200");
    let received = got.recv().await.expect("a request");
    assert!(received.starts_with("PROXY TCP4 192.0.2.7 "), "{received}");
    assert!(received.contains(" 5555 "), "{received}");
    assert!(
      received.contains("x-forwarded-for: 192.0.2.7\r\n"),
      "{received}"
    );
    // Without the header nobody gets in.
    assert_eq!(talk(address, GET).await, "");
  }

  #[tokio::test]
  async fn caps_a_virtual_server_and_says_when_no_server_is_there() {
    let (slow, mut got) = backend("200 OK", "ok", Duration::from_millis(500)).await;
    let (gateway, address) = gateway(
      "concurrent_requests = 1\nunavailable = { status = 504, text = \"back soon\" }",
      &format!("servers = [\"{slow}\"]"),
      "",
    )
    .await;
    let first = tokio::spawn(talk(address, GET));
    got.recv().await.expect("a request");
    assert_eq!(status(&talk(address, GET).await), "503");
    assert_eq!(status(&first.await.expect("an answer")), "200");
    let seen = &gateway.status().virtual_servers[0];
    assert_eq!((seen.requests, seen.refused, seen.state), (2, 1, "up"));

    let new = config(
      "\"127.0.0.1:0\"",
      "unavailable = { status = 504, text = \"back soon\" }",
      &format!("servers = [{{ address = \"{slow}\", state = \"offline\" }}]"),
      "",
    );
    gateway.apply(new).await.expect("a change");
    let answer = talk(address, GET).await;
    assert!(
      status(&answer) == "504" && answer.contains("back soon"),
      "{answer}"
    );
    let seen = &gateway.status().virtual_servers[0];
    assert_eq!((seen.requests, seen.state), (3, "down"), "counts go on");
  }

  #[tokio::test]
  async fn moves_to_another_address_and_finishes_what_runs() {
    let (old, mut got) = backend("200 OK", "old", Duration::from_millis(400)).await;
    let (new, _got) = backend("200 OK", "new", Duration::ZERO).await;
    let (gateway, address) = gateway("", &format!("servers = [\"{old}\"]"), "").await;
    let running = tokio::spawn(talk(address, GET));
    got.recv().await.expect("a request");

    let elsewhere = nobody().await;
    let servers = format!("servers = [\"{new}\"]");
    let changed = config(&format!("\"{elsewhere}\""), "", &servers, "");
    gateway.apply(changed).await.expect("a change");
    assert_eq!(gateway.addresses().await, [elsewhere]);
    assert!(talk(elsewhere, GET).await.ends_with("new"));
    sleep(Duration::from_millis(50)).await;
    assert!(TcpStream::connect(address).await.is_err(), "still open");
    assert!(running.await.expect("an answer").ends_with("old"));
  }

  #[tokio::test]
  async fn a_change_that_cannot_work_changes_nothing() {
    let (server, _got) = backend("200 OK", "ok", Duration::ZERO).await;
    let servers = format!("servers = [\"{server}\"]");
    let (gateway, address) = gateway("", &servers, "").await;
    let taken = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let taken = taken
      .local_addr()
      .map(|at| (taken, at))
      .expect("an address");
    let free = nobody().await;
    let listen = format!("[\"{free}\", \"{}\"]", taken.1);
    let error = gateway
      .apply(config(&listen, "", "servers = [\"127.0.0.1:1\"]", ""))
      .await
      .expect_err("the port is taken");
    assert!(error.contains(&taken.1.to_string()), "{error}");
    assert_eq!(gateway.addresses().await, [address]);
    assert!(TcpStream::connect(free).await.is_err());
    assert_eq!(status(&talk(address, GET).await), "200");
  }

  #[tokio::test]
  async fn fewer_connections_count_once_the_open_ones_end() {
    let (server, _got) = backend("200 OK", "ok", Duration::ZERO).await;
    let servers = format!("servers = [\"{server}\"]");
    let limit = |count: u32| format!("limits = {{ connections = {count} }}");
    let (gateway, address) = gateway("", &servers, &limit(2)).await;
    let mut idle = Vec::new();
    for _ in 0..2 {
      idle.push(TcpStream::connect(address).await.expect("a connection"));
    }
    sleep(Duration::from_millis(50)).await;
    let apply = |count: u32| gateway.apply(config("\"127.0.0.1:0\"", "", &servers, &limit(count)));
    apply(1).await.expect("a change");
    idle.clear();
    sleep(Duration::from_millis(50)).await;
    idle.push(TcpStream::connect(address).await.expect("a connection"));
    let third = tokio::spawn(talk(address, GET));
    sleep(Duration::from_millis(200)).await;
    assert!(!third.is_finished(), "one place, and it is taken");
    apply(2).await.expect("a change");
    let answer = timeout(Duration::from_secs(2), third).await;
    assert_eq!(status(&answer.expect("in time").expect("an answer")), "200");
  }
}
