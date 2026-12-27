//! Ordinary requests take a lane of their own, which must not make a difference to anybody. Each
//! request here is sent twice: as it is, and with a small thing that keeps it out of the lane.
#![cfg(test)]

mod tests {
  use std::collections::BTreeMap;
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, LazyLock};
  use std::time::Duration;

  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
  use tokio::time::{sleep, timeout};

  /// Only the long way reads a list here, and no server ever sees it.
  const LONG_WAY: &str = "Connection: x-nothing, close\r\n";
  const LANE: &str = "Connection: close\r\n";

  /// What the backend says to a request for the path, and then maybe closes the connection.
  fn answer(path: &str) -> &'static str {
    match path.split('?').next().unwrap_or("") {
      "/chunked" => {
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Kind: c\r\n\r\n\
         5;x=y\r\nhello\r\n7\r\n, world\r\n0\r\nTrailer: x\r\n\r\n"
      }
      "/closes" => "HTTP/1.1 200 OK\r\nX-Kind: closes\r\n\r\nto the end",
      "/old" => "HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nold",
      "/empty" => "HTTP/1.1 204 No Content\r\nX-Kind: empty\r\n\r\n",
      "/same" => "HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\n\r\n",
      "/early" => {
        "HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
      }
      "/named" => {
        "HTTP/1.1 200 OK\r\nConnection: X-Private\r\nX-Private: 1\r\nX-Public: 2\r\n\
         Keep-Alive: timeout=5\r\nContent-Length: 2\r\n\r\nok"
      }
      "/many" => {
        static MANY: LazyLock<String> = LazyLock::new(|| {
          let headers: String = (0..90).map(|number| format!("X-{number}: a\r\n")).collect();
          format!("HTTP/1.1 200 OK\r\n{headers}Connection: X-5\r\nContent-Length: 2\r\n\r\nok")
        });
        &MANY
      }
      "/broken" => "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello",
      "/nonsense" => "what?\r\n\r\n",
      "/switches" => "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n",
      "/silent" => "",
      "/away" => {
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/there\r\nContent-Length: 0\r\n\r\n"
      }
      "/bad" => {
        "HTTP/1.1 500 Internal Server Error\r\nSet-Cookie: a=b\r\nSet-Cookie: c=d\r\n\
         Content-Length: 3\r\n\r\nbad"
      }
      _ => "HTTP/1.1 200 OK\r\nServer: b\r\nX-Kind: usual\r\nContent-Length: 5\r\n\r\nhello",
    }
  }

  fn is_whole(text: &str) -> bool {
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
      return false;
    };
    let head = head.to_ascii_lowercase();
    let length = head.split("content-length: ").nth(1);
    let length = length.and_then(|rest| rest.split("\r\n").next()?.parse().ok());
    body.len() >= length.unwrap_or(0)
  }

  struct Backend {
    address: SocketAddr,
    connections: Arc<AtomicUsize>,
    got: UnboundedReceiver<String>,
  }

  /// Stays for the next request, unless its answer ends with the connection.
  async fn backend() -> Backend {
    async fn talk(mut stream: TcpStream, got: UnboundedSender<String>) {
      let (mut text, mut buffer) = (String::new(), [0; 65_536]);
      loop {
        while !is_whole(&text) {
          match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(count) => text.push_str(&String::from_utf8_lossy(&buffer[..count])),
          }
        }
        let text = std::mem::take(&mut text);
        let path = text.split(' ').nth(1).unwrap_or("").to_owned();
        let _ = got.send(text);
        let answer = answer(&path);
        if stream.write_all(answer.as_bytes()).await.is_err() {
          return;
        }
        if ["/closes", "/old", "/nonsense", "/silent"].contains(&path.as_str()) {
          return;
        }
      }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    let (sender, got) = unbounded_channel();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&connections);
    tokio::spawn(async move {
      while let Ok((stream, _)) = listener.accept().await {
        count.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(talk(stream, sender.clone()));
      }
    });
    Backend {
      address,
      connections,
      got,
    }
  }

  struct Setup {
    gateway: Arc<Gateway>,
    address: SocketAddr,
    backend: Backend,
    log: PathBuf,
  }

  async fn setup(test: &str, more: &str) -> Setup {
    let backend = backend().await;
    let main = backend.address;
    let log = std::env::temp_dir().join(format!("limentin-lane-{}-{test}", std::process::id()));
    let _ = std::fs::remove_file(&log);
    let text = format!(
      r#"
      {more}
      [[access_logs]]
      file = {log:?}
      line = '${{virtual_server}} ${{route}} ${{method}} ${{host}} ${{path}} ${{sent_target}} ${{scheme}} ${{version}} ${{client}} ${{header.x-a}} ${{cookie.c}} ${{query.q}} ${{status}} ${{bytes_sent}} ${{finished}} ${{server}} ${{answer.x-kind}} ${{refusal}}'

      [[limiters]]
      name = "none"
      by = "${{header.x-limited}}"
      requests = 1
      seconds = 60

      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      hosts = ["a.com", "*.b.com"]
      unavailable = {{ status = 503, text = "later" }}
      rules = [
        {{ when = "path ~ '^/before/(.*)'", rewrite = "/${{1}}?new=1" }},
        {{ when = "path starts_with '/find'", rewrite = "/found/${{query.a}}" }},
        {{ when = "path starts_with '/ask'", rewrite = "/asked?q=${{query.a}}&n=1" }},
        {{ when = "query.b ~ '(?s)^(.+)$'", rewrite = "/caught/${{1}}" }},
        {{ when = "header.x-refuse != ''", refuse = true }},
        {{ when = "header.x-limited != ''", limit = "none" }},
        {{ when = "header.x-change != ''", headers = {{ set = {{ X-A = "${{host}}", X-Empty = "" }}, add = {{ X-B = "${{header.x-change}}" }}, remove = ["User-Agent"] }} }},
        {{ when = "status >= 500", answer_headers = {{ set = {{ X-Error = "${{status}} ${{server}}" }}, remove = ["Set-Cookie"] }} }},
        {{ when = "answer.x-kind == 'usual'", answer_headers = {{ add = {{ X-Kind = "more" }} }} }},
      ]
      routes = [
        {{ path = "/", pool = "main" }},
        {{ path = "/app", pool = "main", strip_prefix = true, rules = [{{ fix_redirects = true, security_headers = {{}} }}] }},
        {{ path = "/moved", rules = [{{ redirect = {{ to = "https://${{host}}${{path}}", status = 308 }} }}] }},
        {{ path = "/said", rules = [{{ answer = {{ status = 418, text = "tea for ${{client}}" }} }}] }},
        {{ path = "/nothing", rules = [{{ answer = {{ status = 204 }} }}] }},
        {{ path = "/dead", pool = "dead" }},
        {{ path = "/route", pool = "main", rules = [
          {{ when = "path starts_with '/route/find'", rewrite = "/found/${{query.a}}" }},
          {{ when = "path starts_with '/route/ask'", rewrite = "/asked?q=${{query.a}}&n=1" }},
          {{ when = "query.b ~ '(?s)^(.+)$'", rewrite = "/caught/${{1}}" }},
        ] }},
        {{ path = "/small", pool = "main", max_request_bytes = 3 }},
      ]

      [[pools]]
      name = "main"
      servers = ["{main}"]
      passive = {{ failures = 0 }}

      [[pools]]
      name = "dead"
      servers = ["127.0.0.1:1"]
      "#
    );
    let gateway = Gateway::start(Config::parse(&text).expect("a config"));
    let gateway = gateway.await.expect("a gateway");
    let address = gateway.addresses().await[0];
    Setup {
      gateway,
      address,
      backend,
      log,
    }
  }

  async fn send(address: SocketAddr, text: &str) -> String {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    stream.write_all(text.as_bytes()).await.expect("a write");
    let mut all = Vec::new();
    let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut all)).await;
    String::from_utf8_lossy(&all).into_owned()
  }

  /// First line, headers in some order with small names, and the body without its chunks.
  fn read(text: &str) -> (String, BTreeMap<String, Vec<String>>, String) {
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text, ""));
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("").to_owned();
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in lines {
      let (name, value) = line.split_once(": ").unwrap_or((line, ""));
      let values = headers.entry(name.to_ascii_lowercase()).or_default();
      values.push(value.to_owned());
    }
    if let Some(date) = headers.get_mut("date") {
      *date = vec!["now".to_owned()];
    }
    let mut whole = String::new();
    if headers.contains_key("transfer-encoding") {
      let mut rest = body;
      while let Some((length, after)) = rest.split_once("\r\n") {
        let length = usize::from_str_radix(length, 16).unwrap_or(0);
        whole.push_str(after.get(..length).unwrap_or("(cut)"));
        rest = after.get(length + 2..).unwrap_or("");
      }
      whole.push_str(if body.ends_with("0\r\n\r\n") {
        ""
      } else {
        "(cut)"
      });
    } else {
      whole.push_str(body);
    }
    (first, headers, whole)
  }

  const REQUESTS: &[(&str, &str)] = &[
    ("GET /", ""),
    ("GET /x?q=%61&b", "X-A: 1\r\nCookie: a=b; c=\"d\"\r\n"),
    ("HEAD /", ""),
    ("DELETE /thing", ""),
    ("OPTIONS /", "Origin: x\r\n"),
    ("GET /%61//b/%2f", ""),
    ("GET /..;/x", ""),
    ("GET /a/../b", ""),
    ("GET /%zz", ""),
    ("GET /chunked", ""),
    ("HEAD /chunked", ""),
    ("GET /closes", ""),
    ("GET /old", ""),
    ("GET /empty", ""),
    ("GET /same", "If-None-Match: \"x\"\r\n"),
    ("GET /early", ""),
    ("GET /named", ""),
    ("GET /many", ""),
    ("GET /broken", ""),
    ("GET /cookies", "Cookie: a=1\r\nCookie: c=2\r\n"),
    ("GET /cookies", "Cookie: a=é; c=2\r\n"),
    ("GET /nonsense", ""),
    ("GET /switches", ""),
    ("GET /silent", ""),
    ("GET /bad", ""),
    ("GET /before/x?q=1", ""),
    ("GET /before/said", ""),
    ("GET /before/app/away", ""),
    ("GET /x#y", ""),
    ("GET /x?q=1#y", ""),
    ("GET /find?a=plain", ""),
    (
      "GET /find?a=%23%20HTTP/1.1%0d%0aHost:%20a.com%0d%0a%0d%0aGET%20/admin",
      "",
    ),
    ("GET /find?a=x%0d%0aX-Evil:%201", ""),
    ("GET /find?a=x%23y%20z%25%3Fw%C3%A9", ""),
    ("GET /find?a=../up", ""),
    ("GET /ask?a=1%26admin=1%23%20%0d%0aX:1", ""),
    ("GET /x?b=%23%20HTTP/1.1%0d%0aX-Evil:%201", ""),
    ("GET /route/find?a=x%23y%20z%25%3Fw%C3%A9", ""),
    ("GET /route/ask?a=1%26admin=1%23%20%0d%0aX:1", ""),
    ("GET /route?b=%23%20HTTP/1.1%0d%0aX-Evil:%201", ""),
    ("GET /app", ""),
    ("GET /app/x?q=1", ""),
    ("GET /app/away", ""),
    ("GET /away", ""),
    ("GET /moved/x", ""),
    ("GET /said", ""),
    ("HEAD /said", ""),
    ("GET /nothing", ""),
    ("GET /dead", ""),
    ("GET /", "X-Refuse: 1\r\n"),
    (
      "GET /",
      "X-Change: 2\r\nUser-Agent: me\r\nX-A: 1\r\nX-A: 3\r\n",
    ),
    (
      "GET /",
      "X-Forwarded-For: 9.9.9.9\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: evil\r\n\
       Forwarded: for=1.1.1.1\r\nClient-Cert: x\r\nProxy-Authorization: y\r\nKeep-Alive: 5\r\n",
    ),
    ("GET /", "X-Forwarded-For: 9.9.9.9, 127.0.0.1\r\n"),
  ];

  async fn compare(test: &str, more: &str) {
    let mut all = setup(test, more).await;
    for host in ["a.com", "X.b.com:80", "other.com", "a.com."] {
      for (line, headers) in REQUESTS {
        let request = |way| format!("{line} HTTP/1.1\r\nHost: {host}\r\n{headers}{way}\r\n");
        let mut seen = Vec::new();
        for way in [LONG_WAY, LANE] {
          let answer = read(&send(all.address, &request(way)).await);
          let mut asked = Vec::new();
          while let Ok(got) = all.backend.got.try_recv() {
            asked.push(read(&got));
          }
          seen.push((answer, asked));
        }
        assert_eq!(seen[0], seen[1], "{line} for {host} with {headers}");
      }
      if host == "a.com" {
        for (path, body) in [("/post", "hello"), ("/small", "abc"), ("/small", "abcd")] {
          let length = body.len();
          let request = |way| {
            let head = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\n{way}");
            format!("{head}Content-Length: {length}\r\n\r\n{body}")
          };
          let one = read(&send(all.address, &request(LONG_WAY)).await);
          let one = (one, all.backend.got.try_recv().map(|got| read(&got)));
          let other = read(&send(all.address, &request(LANE)).await);
          let other = (other, all.backend.got.try_recv().map(|got| read(&got)));
          assert_eq!(one, other, "{path} {body}");
        }
      }
    }
    all.gateway.stop().await;
    let text = std::fs::read_to_string(&all.log).expect("a log");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len() % 2, 0);
    // Each way has its own words for what is wrong with a server.
    let without_words = |line: &'_ str| match line.split_once(" 502 ") {
      Some((start, end)) => format!("{start} 502 {}", end.split(": ").next().unwrap_or("")),
      None => line.to_owned(),
    };
    for pair in lines.chunks(2) {
      assert_eq!(without_words(pair[0]), without_words(pair[1]));
    }
    let _ = std::fs::remove_file(&all.log);
  }

  #[tokio::test]
  async fn a_request_ends_the_same_in_the_lane_and_outside() {
    compare("same", "").await;
  }

  #[tokio::test]
  async fn the_same_behind_a_trusted_proxy() {
    compare("trusted", "trusted_proxies = [\"127.0.0.0/8\"]").await;
  }

  /// What a client puts into a value of the query never ends the first line for the server.
  #[tokio::test]
  async fn a_rewrite_can_not_smuggle_a_request() {
    let mut all = setup("smuggles", "").await;
    let evil = "%23%20HTTP/1.1%0d%0aHost:%20a.com%0d%0a%0d%0aGET%20/admin";
    for way in [LONG_WAY, LANE] {
      for path in [
        "/find?a=",
        "/ask?a=",
        "/x?b=",
        "/route/find?a=",
        "/route/ask?a=",
        "/route?b=",
      ] {
        let request = format!("GET {path}{evil} HTTP/1.1\r\nHost: a.com\r\n{way}\r\n");
        let _ = send(all.address, &request).await;
        while let Ok(got) = all.backend.got.try_recv() {
          let first = got.split("\r\n").next().unwrap_or_default();
          assert_eq!(first.split(' ').count(), 3, "{got}");
          assert_eq!(got.matches("\r\n\r\n").count(), 1, "{got}");
          assert!(!got.contains('#'), "{got}");
        }
      }
    }
  }

  #[tokio::test]
  async fn ordinary_requests_really_take_the_lane() {
    let all = setup("takes", "").await;
    // `hyper` writes all names of headers small.
    let request = |way| format!("GET / HTTP/1.1\r\nHost: a.com\r\n{way}\r\n");
    let lane = send(all.address, &request(LANE)).await;
    assert!(lane.contains("X-Kind: usual"), "{lane}");
    let long = send(all.address, &request(LONG_WAY)).await;
    assert!(long.contains("x-kind: usual"), "{long}");
  }

  /// A folder with files of every kind, and routes for it.
  async fn with_files(name: &str, more: &str) -> (Arc<Gateway>, SocketAddr, PathBuf) {
    let folder = std::env::temp_dir().join(format!("limentin-lane-{name}-{}", std::process::id()));
    for inner in ["docs", "empty"] {
      std::fs::create_dir_all(folder.join(inner)).expect("a folder");
    }
    let large = "0123456789".repeat(300_000);
    for (file, content) in [
      ("index.html", "home"),
      ("docs/index.html", "docs"),
      ("nothing.txt", ""),
      ("app.js", "plain"),
      ("app.js.gz", "packed"),
      ("run.php", "secret"),
      (".env", "secret"),
      ("large.txt", &large),
    ] {
      std::fs::write(folder.join(file), content).expect("a file");
    }
    let text = format!(
      r#"
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      {more}
      rules = [{{ when = "header.x-pool != ''", pool = "dead" }}]
      routes = [
        {{ path = "/", files = {{ folder = {folder:?}, packed = ["gzip"] }}, rules = [
          {{ security_headers = {{}} }},
          {{ when = "header.x-part != ''", headers = {{ set = {{ Range = "bytes=0-1" }} }} }},
          {{ when = "status == 200", answer_headers = {{ set = {{ X-Length = "${{answer.content-length}}" }} }} }},
        ] }},
        {{ path = "/site", strip_prefix = true, files = {{ folder = {folder:?}, fallback = "/index.html" }} }},
        {{ path = "/else", strip_prefix = true, files = {{ folder = {folder:?}, otherwise = "/app.js" }} }},
        {{ path = "/both", strip_prefix = true, files = {folder:?}, pool = "dead" }},
      ]
      [[pools]]
      name = "dead"
      servers = ["127.0.0.1:1"]
      "#
    );
    let gateway = Gateway::start(Config::parse(&text).expect("a config"));
    let gateway = gateway.await.expect("a gateway");
    let address = gateway.addresses().await[0];
    (gateway, address, folder)
  }

  #[tokio::test]
  async fn files_are_the_same_in_the_lane_and_outside() {
    assert_eq!(compare_files("files", "").await, 7);
  }

  #[tokio::test]
  async fn files_are_the_same_with_compression() {
    let compression = "compression = { types = [\"text/plain\"], min_bytes = 300 }";
    // One client wants it packed.
    assert_eq!(compare_files("packed", compression).await, 4);
  }

  /// How often the large file came as a whole.
  async fn compare_files(name: &str, more: &str) -> usize {
    let (gateway, address, folder) = with_files(name, more).await;
    let tag = "GET /large.txt HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    let (_, headers, _) = read(&send(address, tag).await);
    let tag = &headers["etag"][0];
    let (same, part_of_same) = (
      format!("If-None-Match: {tag}\r\n"),
      format!("If-Range: {tag}\r\nRange: bytes=1048570-1048590\r\n"),
    );
    let mut large = 0;
    for path in [
      "/",
      "/index.html",
      "/docs",
      "/docs/",
      "/docs/?a=b",
      "/empty/",
      "/nothing.txt",
      "/app.js",
      "/run.php",
      "/.env",
      "/no",
      "/large.txt",
      "/large.txt/",
      "/%6carge.txt",
      "/docs//../large.txt",
      "/site",
      "/site/",
      "/site/no/where",
      "/site/large.txt",
      "/else/app.js",
      "/else/no",
      "/both/app.js",
      "/both/no",
    ] {
      for (method, more) in [
        ("GET", ""),
        ("HEAD", ""),
        ("POST", ""),
        ("GET", "Accept-Encoding: gzip, br\r\n"),
        ("GET", "Range: bytes=1-3\r\n"),
        ("GET", "Range: bytes=-3\r\n"),
        ("GET", "Range: bytes=9999999-\r\n"),
        (
          "GET",
          "If-Modified-Since: Sun, 01 Jan 2040 00:00:00 GMT\r\n",
        ),
        ("GET", "If-Match: \"x\"\r\n"),
        ("GET", "X-Part: 1\r\n"),
        ("GET", "X-Pool: 1\r\n"),
        ("GET", &same),
        ("GET", &part_of_same),
      ] {
        let request = |way| format!("{method} {path} HTTP/1.1\r\nHost: a\r\n{more}{way}\r\n");
        let long = read(&send(address, &request(LONG_WAY)).await);
        let lane = read(&send(address, &request(LANE)).await);
        assert!(
          long == lane,
          "{method} {path} {more}: {:?} {:?}",
          long.1,
          lane.1
        );
        large += usize::from(lane.2.len() == 3_000_000);
      }
    }
    gateway.stop().await;
    let _ = std::fs::remove_dir_all(folder);
    large
  }

  #[tokio::test]
  async fn several_parts_of_a_file_are_all_there() {
    let (_gateway, address, folder) = with_files("parts", "").await;
    let request = format!(
      "GET /large.txt HTTP/1.1\r\nHost: a\r\nRange: bytes=0-2,1000000-1300000\r\n{LANE}\r\n"
    );
    let (first, headers, body) = read(&send(address, &request).await);
    assert_eq!(first, "HTTP/1.1 206 Partial Content");
    assert_eq!(headers["content-length"][0], body.len().to_string());
    assert!(body.contains("\r\n\r\n012\r\n--"));
    assert!(body.contains(&"0123456789".repeat(30_000)));
    let _ = std::fs::remove_dir_all(folder);
  }

  #[tokio::test]
  async fn many_files_on_one_connection_and_a_new_version_after_a_second() {
    let (_gateway, address, folder) = with_files("new", "").await;
    let mut stream = TcpStream::connect(address).await.expect("connected");
    let mut ask = async |path: &str| {
      let request = format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n");
      stream.write_all(request.as_bytes()).await.expect("sent");
      let (mut all, mut buffer) = (String::new(), vec![0; 100_000]);
      while !is_whole(&all) {
        let count = stream.read(&mut buffer).await.expect("an answer");
        assert!(count > 0, "closed after {all}");
        all.push_str(&String::from_utf8_lossy(&buffer[..count]));
      }
      read(&all).2
    };
    for _ in 0..3 {
      assert_eq!(ask("/").await, "home");
      assert_eq!(ask("/large.txt").await.len(), 3_000_000);
      assert_eq!(ask("/no").await, "nothing is served here\n");
    }
    std::fs::write(folder.join("index.html"), "new").expect("a file");
    std::fs::write(folder.join("no"), "yes").expect("a file");
    sleep(Duration::from_millis(1100)).await;
    assert_eq!(ask("/").await, "new");
    assert_eq!(ask("/no").await, "yes");
    let _ = std::fs::remove_dir_all(folder);
  }

  #[tokio::test]
  async fn a_limiter_counts_in_the_lane_too() {
    let all = setup("limits", "").await;
    let request = format!("GET / HTTP/1.1\r\nHost: a.com\r\nX-Limited: me\r\n{LANE}\r\n");
    assert!(
      send(all.address, &request)
        .await
        .starts_with("HTTP/1.1 200")
    );
    let (first, headers, body) = read(&send(all.address, &request).await);
    assert_eq!(first, "HTTP/1.1 429 Too Many Requests");
    assert!(headers.contains_key("retry-after"));
    assert_eq!(body, "too many requests\n");
  }

  #[tokio::test]
  async fn many_requests_on_one_connection_also_all_at_once() {
    let all = setup("many", "").await;
    let one = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: a.com\r\n\r\n");
    let mut text = one("/x");
    text += "POST /said HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\n\r\nGET /";
    text += &one("/chunked");
    // From here on, it goes the long way.
    text += "GET /y HTTP/1.1\r\nHost: a.com\r\nExpect: 100-continue\r\n\r\n";
    text += &format!("GET /bad HTTP/1.1\r\nHost: a.com\r\n{LANE}\r\n");
    // In every way that the network can cut it.
    for piece in [1, 7, 50, text.len()] {
      let mut stream = TcpStream::connect(all.address).await.expect("connected");
      let _ = stream.set_nodelay(true);
      let (mut read, mut write) = stream.split();
      let mut got = String::new();
      let send = async {
        for piece in text.as_bytes().chunks(piece) {
          write.write_all(piece).await.expect("written");
          tokio::task::yield_now().await;
        }
      };
      let (_, end) = tokio::join!(send, read.read_to_string(&mut got));
      end.expect("all answers");
      let statuses: Vec<&str> = got
        .split("HTTP/1.1 ")
        .skip(1)
        .map(|answer| answer.get(..3).unwrap_or_default())
        .collect();
      assert_eq!(
        statuses,
        ["200", "418", "200", "200", "500"],
        "{piece}: {got}"
      );
    }
  }

  #[tokio::test]
  async fn connections_to_servers_are_used_again() {
    let all = setup("again", "").await;
    for _ in 0..20 {
      let request = format!("GET / HTTP/1.1\r\nHost: a.com\r\n{LANE}\r\n");
      let answer = send(all.address, &request).await;
      assert!(answer.ends_with("hello"), "{answer}");
    }
    // Each client comes to another thread, and all of them use the same connection.
    assert_eq!(all.backend.connections.load(Ordering::Relaxed), 1);
  }

  #[tokio::test]
  async fn a_connection_that_waits_ends_with_its_address() {
    let all = setup("ends", "").await;
    let mut stream = TcpStream::connect(all.address).await.expect("connected");
    let request = "GET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
    stream.write_all(request.as_bytes()).await.expect("sent");
    let mut start = [0; 12];
    stream.read_exact(&mut start).await.expect("an answer");
    let gateway = Arc::clone(&all.gateway);
    let stop = tokio::spawn(async move { gateway.stop().await });
    sleep(Duration::from_millis(100)).await;
    // The last one gets its answer, and hears that it was the last.
    stream.write_all(request.as_bytes()).await.expect("sent");
    let mut rest = String::new();
    stream.read_to_string(&mut rest).await.expect("an end");
    assert!(rest.contains("connection: close"), "{rest}");
    stop.await.expect("stopped");
  }
}
