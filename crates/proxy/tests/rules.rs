//! Rules in a real gateway, seen from the client and from the backend.
#![cfg(test)]

mod tests {
  use std::net::SocketAddr;
  use std::sync::Arc;
  use std::time::{Duration, Instant};

  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
  use tokio::time::timeout;

  /// Answers with its name, or as the path says: `/status/404`, `/redirect`, `/user`. Returns the
  /// requests that it received.
  async fn backend(name: &'static str) -> (SocketAddr, UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    let (sender, receiver) = unbounded_channel();
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let sender = sender.clone();
        tokio::spawn(async move {
          let Some(request) = read(&mut stream).await else {
            return;
          };
          let path = request.split(' ').nth(1).unwrap_or("").to_owned();
          let _ = sender.send(request);
          let status = path.strip_prefix("/status/").unwrap_or("200");
          let more = match path.as_str() {
            "/redirect" => format!("Location: http://{address}/next\r\n"),
            "/user" => "X-User: ann\r\n".to_owned(),
            "/cookie" => "Set-Cookie: a=b; Path=/\r\nServer: old\r\n".to_owned(),
            _ => String::new(),
          };
          let answer = format!(
            "HTTP/1.1 {status} X\r\n{more}Content-Length: {}\r\nConnection: close\r\n\r\n{name}",
            name.len()
          );
          let _ = stream.write_all(answer.as_bytes()).await;
        });
      }
    });
    (address, receiver)
  }

  async fn read(stream: &mut TcpStream) -> Option<String> {
    let mut text = String::new();
    let mut buffer = [0; 4096];
    loop {
      if let Some((head, body)) = text.split_once("\r\n\r\n") {
        let head = head.to_ascii_lowercase();
        let length = head.split("content-length: ").nth(1);
        let length = length.and_then(|rest| rest.split("\r\n").next()?.parse().ok());
        if body.len() >= length.unwrap_or(0) {
          return Some(text);
        }
      }
      let count = stream
        .read(&mut buffer)
        .await
        .ok()
        .filter(|count| *count > 0)?;
      text.push_str(&String::from_utf8_lossy(&buffer[..count]));
    }
  }

  struct Setup {
    _gateway: Arc<Gateway>,
    address: SocketAddr,
    main: UnboundedReceiver<String>,
    other: UnboundedReceiver<String>,
  }

  /// A gateway with the pools `main` and `other`.
  async fn setup(server: &str, route: &str, rest: &str) -> Setup {
    let (main, main_got) = backend("main").await;
    let (other, other_got) = backend("other").await;
    let text = format!(
      r#"
      {rest}
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      compression = {{ min_bytes = 100 }}
      rules = [{server}]
      routes = [
        {{ path = "/", pool = "main", rules = [{route}] }},
        {{ path = "/kept", pool = "main", buffer = {{ request_bytes = 100, answer_bytes = 100 }} }},
        {{ path = "/small", pool = "main", max_request_bytes = 10 }},
        {{ path = "/app", pool = "main", strip_prefix = true, rules = [{{ fix_redirects = true }}] }},
      ]

      [[pools]]
      name = "main"
      servers = ["{main}"]

      [[pools]]
      name = "other"
      servers = ["{other}"]
      "#
    );
    let config = Config::parse(&text).expect("a config");
    let gateway = Gateway::start(config).await.expect("a gateway");
    let address = gateway.addresses().await[0];
    Setup {
      _gateway: gateway,
      address,
      main: main_got,
      other: other_got,
    }
  }

  impl Setup {
    async fn ask(&self, head: &str, body: &str) -> String {
      let request = format!(
        "{head}\r\nHost: shop.example.com\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
      );
      let mut stream = TcpStream::connect(self.address)
        .await
        .expect("a connection");
      stream.write_all(request.as_bytes()).await.expect("a write");
      let mut all = Vec::new();
      let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut all)).await;
      String::from_utf8_lossy(&all).into_owned()
    }

    async fn get(&self, path: &str) -> String {
      self.ask(&format!("GET {path} HTTP/1.1"), "").await
    }
  }

  #[tokio::test]
  async fn bodies_have_a_limit() {
    let mut all = setup("", "", "").await;
    let long = all.ask("POST /small HTTP/1.1", "12345678901").await;
    assert_eq!(status(&long), "413");
    assert!(all.main.try_recv().is_err());
    let short = all.ask("POST /small HTTP/1.1", "1234567890").await;
    assert_eq!(status(&short), "200");
    // This client doesn't say how long it is.
    let mut stream = TcpStream::connect(all.address).await.expect("a connection");
    let head = "POST /small HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
    let body = "6\r\nabcdef\r\n6\r\nabcdef\r\n0\r\n\r\n";
    let request = format!("{head}{body}");
    stream.write_all(request.as_bytes()).await.expect("a write");
    let mut buffer = [0; 100];
    let count = stream.read(&mut buffer).await.expect("an answer");
    assert_eq!(status(&String::from_utf8_lossy(&buffer[..count])), "413");
  }

  fn status(answer: &str) -> &str {
    answer.get(9..12).unwrap_or("")
  }

  fn header<'a>(answer: &'a str, name: &str) -> Option<&'a str> {
    let mut lines = answer.split("\r\n\r\n").next()?.lines().skip(1);
    lines
      .find_map(|line| {
        line
          .split_once(": ")
          .filter(|(other, _)| other.eq_ignore_ascii_case(name))
      })
      .map(|(_, value)| value)
  }

  fn first_line(request: &str) -> &str {
    request.lines().next().unwrap_or("")
  }

  #[tokio::test]
  async fn rewrites_and_chooses_the_route_after_it() {
    let mut all = setup(
      r#"{ when = "path ~ '^/old/(.*)$'", rewrite = "/app/${1}" },
         { when = "path starts_with '/tidy'", rewrite = "/x?only=${query.b}" }"#,
      r#"{ when = "path == '/last'", rewrite = "/word" }"#,
      "",
    )
    .await;
    for (path, wanted) in [
      ("/old/a%20b?c=d", "GET /a%20b?c=d HTTP/1.1"),
      ("/tidy?a=1&b=2%26", "GET /x?only=2%26 HTTP/1.1"),
      ("/last", "GET /word HTTP/1.1"),
      ("//as//it/%69s", "GET //as//it/is HTTP/1.1"),
      ("/app//x", "GET /x HTTP/1.1"),
    ] {
      assert_eq!(status(&all.get(path).await), "200", "{path}");
      let got = all.main.recv().await.expect("a request");
      assert_eq!(first_line(&got), wanted);
    }
  }

  #[tokio::test]
  async fn changes_headers_in_both_directions() {
    let mut all = setup(
      r#"{ headers = { set = { X-Real = "${client}", Host = "inside" }, add = { X-Tag = "${header.x-tag}2" }, remove = ["User-Agent"] },
          answer_headers = { set = { X-Status = "${status} from ${server}", X-Empty = "" }, remove = ["Server"] },
          cookies = { path = "/shop", secure = true } }"#,
      "",
      "",
    )
    .await;
    let request = "GET /cookie HTTP/1.1\r\nX-Tag: 1\r\nX-Real: forged\r\nX_Real: forged\r\n\
      X_Forwarded-For: forged\r\nMy_Own: 1\r\nUser-Agent: me";
    let answer = all.ask(request, "").await;
    let got = all
      .main
      .recv()
      .await
      .expect("a request")
      .to_ascii_lowercase();
    assert!(got.contains("x-real: 127.0.0.1\r\n") && !got.contains("forged"));
    // Only what the gateway says itself can't be said in another way.
    assert!(got.contains("my_own: 1\r\n"), "{got}");
    assert!(got.contains("host: inside\r\n") && !got.contains("user-agent"));
    assert!(got.contains("x-tag: 1\r\n") && got.contains("x-tag: 12\r\n"));
    let seen = header(&answer, "x-status").expect("a header");
    assert!(seen.starts_with("200 from 127.0.0.1:"), "{seen}");
    assert_eq!(header(&answer, "server"), None);
    assert_eq!(header(&answer, "x-empty"), None);
    assert_eq!(
      header(&answer, "set-cookie"),
      Some("a=b; Path=/shop; Secure")
    );
  }

  #[tokio::test]
  async fn a_value_from_the_client_cant_add_a_header() {
    let mut all = setup("", r#"{ headers = { set = { X-Q = "${query.q}" } } }"#, "").await;
    let answer = all.get("/?q=a%0d%0aX-Admin:%20yes").await;
    assert_eq!(status(&answer), "400");
    assert!(all.main.try_recv().is_err());
  }

  #[tokio::test]
  async fn answers_by_itself() {
    let mut all = setup(
      r#"{ when = "path == '/go'", redirect = { to = "https://${host}/there?${query}", status = 308 } },
         { when = "path == '/ok'", answer = { text = "fine, ${client}" } },
         { when = "path == '/bad'", redirect = "/${query.x}" }"#,
      "",
      "",
    )
    .await;
    let answer = all.get("/go?a=1").await;
    assert_eq!(status(&answer), "308");
    let to = header(&answer, "location");
    assert_eq!(to, Some("https://shop.example.com/there?a=1"));
    assert!(all.get("/ok").await.ends_with("\r\n\r\nfine, 127.0.0.1"));
    let head = all.ask("HEAD /ok HTTP/1.1", "").await;
    assert_eq!(header(&head, "content-length"), Some("15"));
    assert!(head.ends_with("\r\n\r\n"));
    assert_eq!(status(&all.get("/bad?x=a%0ab").await), "400");
    assert!(all.main.try_recv().is_err());
  }

  #[tokio::test]
  async fn own_pages_for_errors_of_backends_and_of_the_gateway() {
    let mut all = setup(
      r#"{ when = "status == 404", fetch = { pool = "other", path = "/pages/${status}.html" } },
         { when = "status >= 500", answer = { status = 503, text = "back soon" } },
         { when = "path == '/closed'", limit = "none" },
         { when = "status == 429", answer = { status = 429, text = "slowly" } }"#,
      "",
      r#"
      [[limiters]]
      name = "none"
      by = "x"
      requests = 1
      seconds = 60
      "#,
    )
    .await;
    let answer = all.get("/status/404").await;
    assert_eq!(status(&answer), "404");
    assert!(answer.ends_with("other"), "{answer}");
    let page = all.other.recv().await.expect("a request");
    assert_eq!(first_line(&page), "GET /pages/404.html HTTP/1.1");
    let answer = all.get("/status/500").await;
    assert_eq!(status(&answer), "503");
    assert!(answer.ends_with("back soon"));
    assert_eq!(status(&all.get("/closed").await), "200");
    let answer = all.get("/closed").await;
    assert_eq!(status(&answer), "429");
    assert!(answer.ends_with("slowly"));
    assert!(header(&answer, "retry-after").is_some());
    let _ = all.main.recv().await;
  }

  #[tokio::test]
  async fn an_own_page_keeps_the_status_and_tables_read_it() {
    let all = setup(
      r#"{ answer_headers = { set = { x-kind = "${table.kinds}" } } },
         { when = "table.kinds == 'broken'", answer = { text = "sorry" } }"#,
      "",
      r#"
      [[tables]]
      name = "kinds"
      by = "${status}"
      patterns = [{ matches = "^5", value = "broken" }]
      default = "fine"
      "#,
    )
    .await;
    for wanted in ["500", "502"] {
      let answer = all.get(&format!("/status/{wanted}")).await;
      assert_eq!(status(&answer), wanted);
      assert!(answer.ends_with("sorry"), "{answer}");
    }
    let answer = all.get("/").await;
    assert_eq!(header(&answer, "x-kind"), Some("fine"));
    assert!(answer.ends_with("main"), "{answer}");
  }

  #[tokio::test]
  async fn redirects_of_the_backend_lead_to_the_gateway() {
    let all = setup("", "", "").await;
    let answer = all.get("/app/redirect").await;
    assert_eq!(header(&answer, "location"), Some("/app/next"));
  }

  #[tokio::test]
  async fn asks_another_service_who_may_pass() {
    let mut all = setup(
      r#"{ when = "path starts_with '/in'", ask = { pool = "other", path = "/${query.as}", copy_headers = ["X-User"] } }"#,
      "",
      "",
    )
    .await;
    let post = "POST /in?as=user HTTP/1.1\r\nX-User: forged";
    assert_eq!(status(&all.ask(post, "hello").await), "200");
    let asked = all.other.recv().await.expect("a question");
    assert_eq!(first_line(&asked), "GET /user HTTP/1.1");
    assert!(asked.contains("x-forwarded-method: POST\r\n"));
    assert!(asked.contains("x-forwarded-uri: /in?as=user\r\n"));
    assert!(!asked.contains("content-length") && asked.ends_with("\r\n\r\n"));
    let got = all.main.recv().await.expect("a request");
    assert!(got.contains("x-user: ann\r\n") && !got.contains("forged"));
    assert!(got.ends_with("hello"));
    assert_eq!(status(&all.get("/in?as=status/403").await), "403");
    assert_eq!(status(&all.get("/in?as=status/500").await), "502");
    assert!(all.main.try_recv().is_err());
  }

  #[tokio::test]
  async fn copies_requests_with_their_body() {
    let mut all = setup("", r#"{ copy_to = "other" }"#, "").await;
    let answer = all.ask("POST /a HTTP/1.1", "hello").await;
    assert!(answer.ends_with("main"));
    for got in [all.main.recv().await, all.other.recv().await] {
      let got = got.expect("a request");
      assert!(got.starts_with("POST /a") && got.ends_with("hello"));
    }
  }

  #[tokio::test]
  async fn chooses_by_tables_splits_counters_and_the_body() {
    let mut all = setup(
      r#"{ when = "table.friends == 'yes'", pool = "other" },
         { when = "split.all == 'new' && path == '/split'", pool = "other", last = true },
         { when = "method == 'POST' && json.order.kind == 'big'", pool = "other" },
         { when = "path == '/login'", count = "logins" },
         { when = "path == '/login' && counter.logins > 2", answer = { status = 403 } }"#,
      "",
      r#"
      limits = { inspect_bytes = 50 }
      [[tables]]
      name = "friends"
      by = "${header.x-from}"
      kind = "network"
      entries = { "10.0.0.0/8" = "yes" }

      [[splits]]
      name = "all"
      by = "${client}"
      parts = [{ value = "new", percent = 100 }]

      [[counters]]
      name = "logins"
      by = "${client}"
      seconds = 60
      "#,
    )
    .await;
    let from = |address| format!("GET / HTTP/1.1\r\nX-From: {address}");
    assert!(all.ask(&from("10.1.1.1"), "").await.ends_with("other"));
    assert!(all.ask(&from("11.1.1.1"), "").await.ends_with("main"));
    assert!(all.get("/split").await.ends_with("other"));
    let order = |kind: &str| format!(r#"{{"order": {{"kind": "{kind}"}}}}"#);
    let post = "POST / HTTP/1.1";
    assert!(all.ask(post, &order("big")).await.ends_with("other"));
    assert!(all.ask(post, &order("small")).await.ends_with("main"));
    let long = order(&"x".repeat(100));
    assert_eq!(status(&all.ask(post, &long).await), "413");
    // Nobody needs this one's body.
    assert_eq!(status(&all.ask("PUT / HTTP/1.1", &long).await), "200");
    for wanted in ["200", "200", "403", "403"] {
      assert_eq!(status(&all.get("/login").await), wanted);
    }
    let mut last = String::new();
    while let Ok(got) = all.main.try_recv() {
      if got.starts_with("POST") {
        last = got;
      }
    }
    assert!(last.ends_with(&order("small")), "the body still arrives");
  }

  #[tokio::test]
  async fn limits_the_speed_of_answers_and_causes_faults() {
    let all = setup(
      r#"{ when = "path == '/slow'", limit = "speed", answer = { text = "0123456789" } },
         { when = "path == '/late'", fault = { delay_ms = 300, status = 418 } }"#,
      "",
      r#"
      [[limiters]]
      name = "speed"
      by = "${client}"
      bytes_per_second = 20
      "#,
    )
    .await;
    let start = Instant::now();
    assert!(all.get("/slow").await.ends_with("0123456789"));
    assert!(all.get("/slow").await.ends_with("0123456789"));
    let start_of_fault = Instant::now();
    assert!(start.elapsed() < Duration::from_secs(4));
    assert_eq!(status(&all.get("/late").await), "418");
    assert!(start_of_fault.elapsed() >= Duration::from_millis(300));
  }

  #[tokio::test]
  async fn packs_answers_but_no_secrets() {
    let long = "x".repeat(5000);
    let mut all = setup(
      &format!(
        r#"{{ when = "path == '/page'", answer = {{ text = "{long}", content_type = "text/html; charset=utf-8" }}, answer_headers = {{ set = {{ ETag = "\"a\"" }} }} }},
           {{ when = "path == '/image'", answer = {{ text = "{long}", content_type = "image/png" }} }}"#
      ),
      "",
      "trusted_proxies = [\"127.0.0.1\"]\n",
    )
    .await;
    let get =
      |path: &str, more: &str| format!("GET {path} HTTP/1.1\r\nAccept-Encoding: gzip{more}");
    let is_packed = |answer: &str| header(answer, "content-encoding") == Some("gzip");
    let answer = all.ask(&get("/page", ""), "").await;
    assert!(is_packed(&answer) && answer.len() < 1000, "{answer}");
    assert_eq!(header(&answer, "vary"), Some("Accept-Encoding"));
    assert_eq!(header(&answer, "etag"), Some("W/\"a\""));
    let plain = all.get("/page").await;
    assert!(!is_packed(&plain) && header(&plain, "vary").is_some());
    let own = "\r\nCookie: session=1";
    assert!(is_packed(&all.ask(&get("/page", own), "").await));
    let own = "\r\nCookie: session=1\r\nX-Forwarded-Proto: https";
    assert!(!is_packed(&all.ask(&get("/page", own), "").await));
    assert!(!is_packed(&all.ask(&get("/image", ""), "").await));
    assert!(all.main.try_recv().is_err());
  }

  #[tokio::test]
  async fn a_slow_upload_keeps_no_backend_busy() {
    let mut all = setup("", "", "").await;
    let mut stream = TcpStream::connect(all.address).await.expect("a connection");
    let head = "POST /kept HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 4\r\n\r\n";
    stream.write_all(head.as_bytes()).await.expect("a write");
    stream.write_all(b"ab").await.expect("a write");
    let wait = Duration::from_millis(200);
    assert!(timeout(wait, all.main.recv()).await.is_err());
    stream.write_all(b"cd").await.expect("a write");
    let got = all.main.recv().await.expect("a request");
    assert!(got.ends_with("abcd"));
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.expect("an answer");
    assert!(answer.ends_with("main"));
  }
}
