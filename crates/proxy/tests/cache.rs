//! The cache and the files of a route, through a whole gateway.
#![cfg(test)]

mod tests {
  use std::collections::HashMap;
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use limentin_config::Config;
  use limentin_proxy::{Gateway, Purge};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::{sleep, timeout};

  const SOON: Duration = Duration::from_secs(20);

  /// Counts requests. What it answers says what it got, and the query says which headers it sends:
  /// `/a?cache-control=max-age=5`.
  async fn backend() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    let count = Arc::new(AtomicUsize::new(0));
    let theirs = Arc::clone(&count);
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let count = Arc::clone(&theirs);
        tokio::spawn(async move {
          while let Some(head) = read_head(&mut stream).await {
            let number = count.fetch_add(1, Ordering::SeqCst) + 1;
            // Time for others to ask for the same.
            sleep(Duration::from_millis(100)).await;
            let target = head.split(' ').nth(1).unwrap_or_default();
            let (_, query) = target.split_once('?').unwrap_or((target, ""));
            let headers = query.split('&').filter(|part| part.contains('='));
            let headers: String = headers
              .filter_map(|part| part.split_once('='))
              .map(|(name, value)| format!("{name}: {value}\r\n"))
              .collect();
            let body = format!("{number}\n{head}");
            let answer = format!(
              "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\n\r\n{body}",
              body.len()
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

  async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
      head.push(stream.read_u8().await.ok()?);
    }
    Some(String::from_utf8_lossy(&head).into_owned())
  }

  struct Got {
    status: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
  }

  impl Got {
    fn header(&self, name: &str) -> &str {
      self.headers.get(name).map_or("", String::as_str)
    }

    fn text(&self) -> String {
      String::from_utf8_lossy(&self.body).into_owned()
    }
  }

  async fn ask(address: SocketAddr, line: &str, headers: &str) -> Got {
    let stream = TcpStream::connect(address).await.expect("a connection");
    ask_over(stream, line, headers).await
  }

  async fn ask_over(mut stream: TcpStream, line: &str, headers: &str) -> Got {
    let request = format!("{line} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n{headers}\r\n");
    stream.write_all(request.as_bytes()).await.expect("sent");
    let head = timeout(SOON, read_head(&mut stream)).await;
    let head = head.expect("in time").expect("a head");
    let mut body = Vec::new();
    let read = timeout(SOON, stream.read_to_end(&mut body)).await;
    read.expect("in time").expect("a body");
    let headers = head
      .lines()
      .skip(1)
      .filter_map(|line| line.split_once(": "));
    let headers = headers.map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()));
    Got {
      status: head.split(' ').nth(1).unwrap_or_default().to_owned(),
      headers: headers.collect(),
      body,
    }
  }

  fn config(backend: SocketAddr, rules: &str, route: &str, server: &str) -> Config {
    let text = format!(
      r#"
      [[caches]]
      name = "main"
      memory_mb = 16
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      {server}
      rules = [
        {{ answer_headers = {{ set = {{ x-cache = "${{cache}}" }} }} }},
        {rules}
      ]
      routes = [{{ path = "/", {route} }}]
      [[pools]]
      name = "app"
      servers = ["{backend}"]
      "#
    );
    Config::parse(&text).expect("a config")
  }

  async fn start(config: Config) -> (Arc<Gateway>, SocketAddr) {
    let gateway = Gateway::start(config).await.expect("a gateway");
    let addresses = gateway.addresses().await;
    let address = addresses.first().copied().expect("an address");
    (gateway, address)
  }

  const POOL: &str = "pool = \"app\"";
  const MINUTE: &str = "GET /a?cache-control=max-age=60";

  #[tokio::test]
  async fn the_backend_answers_once() {
    let (backend, count) = backend().await;
    let rules = "{ cache = { in = \"main\", tell_clients = true } }";
    let (gateway, web) = start(config(backend, rules, POOL, "")).await;
    let first = ask(web, MINUTE, "").await;
    assert_eq!((first.header("x-cache"), first.header("age")), ("miss", ""));
    assert_eq!(first.header("cache-status"), "main; fwd=uri-miss; stored");
    let second = ask(web, MINUTE, "Range: bytes=0-0\r\n").await;
    assert_eq!((second.header("x-cache"), &*second.text()), ("hit", "1"));
    assert_eq!((&*second.status, second.header("age")), ("206", "0"));
    assert_eq!(second.header("cache-status"), "main; hit");
    let head = ask(web, &MINUTE.replace("GET", "HEAD"), "").await;
    let length = first.body.len().to_string();
    assert_eq!(
      (head.header("content-length"), head.body.len()),
      (&*length, 0)
    );
    // It stays when the config changes, but not when somebody changes what is there.
    let rules =
      format!("{rules}, {{ headers = {{ set = {{ x-new = \"1\" }} }}, when = 'path == \"/b\"' }}");
    let next = config(backend, &rules, POOL, "");
    gateway.apply(next).await.expect("applied");
    let web = gateway.addresses().await.first().copied().expect("one");
    assert_eq!(ask(web, MINUTE, "").await.header("x-cache"), "hit");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let post = ask(web, &MINUTE.replace("GET", "POST"), "Content-Length: 0\r\n").await;
    assert_eq!(post.header("x-cache"), "pass");
    assert_eq!(ask(web, MINUTE, "").await.header("x-cache"), "miss");
    let prefix = Purge::Prefix("http://a.test/".to_owned());
    assert_eq!(gateway.purge("main", prefix).await, Ok(1));
    assert!(gateway.purge("other", Purge::All).await.is_err());
    assert_eq!(ask(web, MINUTE, "").await.header("x-cache"), "miss");
    let status = gateway.status();
    let cache = status.caches.first().expect("a cache");
    assert_eq!(
      (cache.size.entries, cache.requests.get("miss")),
      (1, Some(&3))
    );
  }

  #[tokio::test]
  async fn a_thousand_clients_and_one_expired_page() {
    let (backend, count) = backend().await;
    let (_gateway, web) = start(config(backend, "{ cache = \"main\" }", POOL, "")).await;
    let line = "GET /a?cache-control=max-age=1";
    ask(web, line, "").await;
    sleep(Duration::from_millis(1100)).await;
    // macOS resets connections when more than 128 wait to be accepted, so they open one by one. The
    // requests still come together.
    let mut streams = Vec::new();
    for _ in 0..1000 {
      streams.push(TcpStream::connect(web).await.expect("a connection"));
    }
    let clients = streams.into_iter();
    let clients: Vec<_> = clients
      .map(|stream| tokio::spawn(ask_over(stream, line, "")))
      .collect();
    let mut ways: HashMap<String, usize> = HashMap::new();
    for client in clients {
      let got = client.await.expect("an answer");
      assert!(got.text().starts_with("2\n"), "{}", got.text());
      *ways.entry(got.header("x-cache").to_owned()).or_default() += 1;
    }
    assert_eq!(ways.get("expired"), Some(&1), "{ways:?}");
    assert_eq!(count.load(Ordering::SeqCst), 2);
  }

  #[tokio::test]
  async fn no_client_chooses_what_others_get() {
    let (backend, _) = backend().await;
    let rules = "{ headers = { set = { x-country = \"${header.x-from}\" } } }, \
       { cache = \"main\" }";
    let (_gateway, web) = start(config(backend, rules, POOL, "")).await;
    let evil = "X-Original-URL: /evil\r\nX-Forwarded-Host: evil\r\nX-Forwarded-Scheme: evil\r\n";
    let first = ask(web, MINUTE, evil).await;
    assert_eq!(first.header("x-cache"), "miss");
    assert!(!first.text().contains("evil"), "{}", first.text());
    // What a rule sets is part of the key.
    let other = ask(web, MINUTE, "X-From: fr\r\n").await;
    assert_eq!(other.header("x-cache"), "miss");
    assert!(other.text().contains("x-country: fr"), "{}", other.text());
    assert_eq!(
      ask(web, MINUTE, "X-From: fr\r\n").await.header("x-cache"),
      "hit"
    );
    assert_eq!(ask(web, MINUTE, "").await.header("x-cache"), "hit");
    let private = "GET /b?cache-control=private";
    ask(web, private, "").await;
    assert_eq!(ask(web, private, "").await.header("x-cache"), "pass");
    let with_body = ask(
      web,
      "GET /c?cache-control=max-age=60",
      "Content-Length: 1\r\n\r\nx",
    )
    .await;
    assert_eq!(with_body.header("x-cache"), "pass");
  }

  #[tokio::test]
  async fn one_plain_answer_is_packed_for_those_who_want_it() {
    let (backend, count) = backend().await;
    let server = "compression = { min_bytes = 1 }";
    let (_gateway, web) = start(config(backend, "{ cache = \"main\" }", POOL, server)).await;
    let line = "GET /a?cache-control=max-age=60&content-type=text/css";
    for (wish, coding) in [("", ""), ("Accept-Encoding: gzip\r\n", "gzip")] {
      let got = ask(web, line, wish).await;
      assert_eq!(got.header("content-encoding"), coding);
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
  }

  fn folder(name: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("limentin-{name}-{}", std::process::id()));
    std::fs::create_dir_all(folder.join("docs")).expect("a folder");
    for (file, text) in [
      ("index.html", "home"),
      ("docs/index.html", ""),
      ("docs/a.txt", "0123456789"),
      (".env", "x"),
    ] {
      std::fs::write(folder.join(file), text).expect("a file");
    }
    folder
  }

  #[tokio::test]
  async fn a_route_serves_files_and_the_pool_the_rest() {
    let (backend, count) = backend().await;
    let folder = folder("files");
    let route = format!("files = {folder:?}, pool = \"app\"");
    let (_gateway, web) = start(config(backend, "{ cache = \"main\" }", &route, "")).await;
    let home = ask(web, "GET /", "").await;
    assert_eq!(
      (&*home.text(), home.header("content-type")),
      ("home", "text/html; charset=utf-8")
    );
    let tag = format!("If-None-Match: {}\r\n", home.header("etag"));
    assert_eq!(ask(web, "GET /", &tag).await.status, "304");
    let part = ask(web, "GET /docs/a.txt", "Range: bytes=-3\r\n").await;
    assert_eq!((&*part.status, &*part.text()), ("206", "789"));
    let head = ask(web, "HEAD /docs/a.txt", "").await;
    assert_eq!((head.header("content-length"), head.body.len()), ("10", 0));
    assert_eq!(ask(web, "GET /docs", "").await.header("location"), "/docs/");
    assert_eq!(count.load(Ordering::SeqCst), 0);
    for path in [
      "/nothing?cache-control=max-age=9",
      "/.env",
      "/docs/..%2f..%2fetc/passwd",
    ] {
      let got = ask(web, &format!("GET {path}"), "").await;
      assert!(
        got.text().contains("GET /") || got.status == "400",
        "{path}: {}",
        got.text()
      );
    }
    assert_eq!(
      ask(web, "POST /", "Content-Length: 0\r\n")
        .await
        .header("x-cache"),
      "pass"
    );
    let _ = std::fs::remove_dir_all(folder);
  }

  #[tokio::test]
  async fn files_without_a_pool_refuse_the_rest() {
    let (backend, _) = backend().await;
    let folder = folder("only");
    let route = format!("strip_prefix = true, files = {folder:?}");
    let route = route.replace("strip_prefix = true, ", "") + " }, { path = \"/x\", " + &route;
    let (_gateway, web) = start(config(backend, "", &route, "")).await;
    // Links of the page would lead to other places without the slash.
    assert_eq!(ask(web, "GET /x?a", "").await.header("location"), "/x/?a");
    assert_eq!(ask(web, "GET /x/", "").await.text(), "home");
    assert_eq!(ask(web, "GET /nothing", "").await.status, "404");
    assert_eq!(ask(web, "GET /.env", "").await.status, "404");
    let post = ask(web, "POST /", "Content-Length: 0\r\n").await;
    assert_eq!((&*post.status, post.header("allow")), ("405", "GET, HEAD"));
    let _ = std::fs::remove_dir_all(folder);
  }
}
