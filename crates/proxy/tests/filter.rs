//! The filter for attacks and the check of bots, through a whole gateway.
#![cfg(test)]

mod tests {
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use aws_lc_rs::digest::{SHA256, digest};
  use http::HeaderMap;
  use limentin_config::Config;
  use limentin_proxy::{Gateway, Question};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::{sleep, timeout};

  const SOON: Duration = Duration::from_secs(60);
  const ATTACK: &str = "?id=1%27%20UNION%20SELECT%20password%20FROM%20users--";
  const BLOCK: &str = "[[filters]]\nname = 'web'\nmode = 'block'";
  const USE: &str = "{ filter = 'web' }";
  const TELL: &str = "{ filter = 'web' }, { answer_headers = { set = { x-filter = \
                      '${filter.result} ${filter.score} ${filter.rules}' } } }";

  /// Answers each request with what `reply` makes of its head and body.
  async fn serve(
    reply: impl Fn(&str, &str) -> (String, String) + Send + Sync + 'static,
  ) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    let reply = Arc::new(reply);
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let reply = Arc::clone(&reply);
        tokio::spawn(async move {
          while let Some(head) = read_head(&mut stream).await {
            let length = head.lines().find_map(|line| {
              let (name, value) = line.split_once(": ")?;
              let is_length = name.eq_ignore_ascii_case("content-length");
              is_length.then(|| value.parse::<usize>().ok()).flatten()
            });
            let mut body = vec![0; length.unwrap_or(0)];
            if stream.read_exact(&mut body).await.is_err() {
              return;
            }
            let (headers, body) = reply(&head, &String::from_utf8_lossy(&body));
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
    address
  }

  /// Says how long the body was that it got.
  async fn backend() -> SocketAddr {
    serve(|_, body| (String::new(), format!("got {}", body.len()))).await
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
    headers: Vec<(String, String)>,
    text: String,
  }

  impl Got {
    fn header(&self, name: &str) -> &str {
      let mut headers = self.headers.iter();
      headers
        .find(|(one, _)| one == name)
        .map_or("", |(_, value)| value)
    }
  }

  async fn visit(address: SocketAddr, line: &str, headers: &str, body: &str) -> Got {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let length = body.len();
    let request = format!(
      "{line} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\
       Content-Length: {length}\r\n{headers}\r\n{body}"
    );
    // A gateway that refuses a long body doesn't read all of it.
    let _ = stream.write_all(request.as_bytes()).await;
    let head = timeout(SOON, read_head(&mut stream)).await;
    let head = head.expect("in time").expect("a head");
    let mut body = Vec::new();
    let _ = timeout(SOON, stream.read_to_end(&mut body)).await;
    let headers = head
      .lines()
      .skip(1)
      .filter_map(|line| line.split_once(": "));
    let headers = headers.map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()));
    Got {
      status: head.split(' ').nth(1).unwrap_or_default().to_owned(),
      headers: headers.collect(),
      text: String::from_utf8_lossy(&body).into_owned(),
    }
  }

  async fn ask(address: SocketAddr, line: &str, headers: &str, body: &str) -> Got {
    let headers = format!("User-Agent: test\r\nAccept: */*\r\n{headers}");
    visit(address, line, &headers, body).await
  }

  async fn status(address: SocketAddr, line: &str) -> String {
    ask(address, line, "", "").await.status
  }

  fn config(backend: SocketAddr, rules: &str, more: &str) -> Config {
    let text = format!(
      r#"
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      rules = [{rules}]
      routes = [
        {{ path = "/open", pool = "app", rules = [{{ filter = "off" }}] }},
        {{ path = "/seen", pool = "app", rules = [
          {{ filter = {{ name = "web", mode = "watch" }} }}
        ] }},
        {{ path = "/", pool = "app" }},
      ]
      [[pools]]
      name = "app"
      servers = ["{backend}"]
      {more}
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

  /// A file that goes away with the test.
  struct File(PathBuf);

  impl File {
    fn new(text: &str) -> Self {
      static NUMBER: AtomicUsize = AtomicUsize::new(0);
      let number = NUMBER.fetch_add(1, Ordering::Relaxed);
      let name = format!("limentin-filter-{}-{number}", std::process::id());
      let path = std::env::temp_dir().join(name);
      std::fs::write(&path, text).expect("a file");
      Self(path)
    }

    fn name(&self) -> String {
      self.0.display().to_string()
    }
  }

  impl Drop for File {
    fn drop(&mut self) {
      let _ = std::fs::remove_file(&self.0);
    }
  }

  #[tokio::test]
  async fn a_route_chooses_between_refusing_watching_and_neither() {
    let log = File::new("");
    let metrics = "[metrics]\nlisten = '127.0.0.1:0'";
    let more = format!("{BLOCK}\nlog = '{}'\n{metrics}", log.name());
    let (gateway, web) = start(config(backend().await, TELL, &more)).await;
    let got = ask(web, "GET /?id=7", "", "").await;
    let told = (got.status.as_str(), got.header("x-filter").trim());
    assert_eq!(told, ("200", "clean 0"));
    let got = ask(web, &format!("GET /{ATTACK}&password=hunter2"), "", "").await;
    assert_eq!(got.status, "403");
    assert!(!got.text.contains("942"), "a client learns: {}", got.text);
    let got = ask(web, &format!("GET /seen{ATTACK}"), "", "").await;
    assert_eq!(got.status, "200");
    let told = got.header("x-filter");
    assert!(told.starts_with("found ") && told.contains("942"), "{told}");
    assert_eq!(status(web, &format!("GET /open{ATTACK}")).await, "200");

    let found = gateway.findings("web").expect("a filter");
    assert!(found.iter().any(|one| one.finding.rule.starts_with("942")));
    assert!(gateway.findings("other").is_err());
    let page = gateway.metrics_address().await.expect("an address");
    let page = ask(page, "GET /metrics", "", "").await.text;
    for result in ["clean", "found", "refused"] {
      let labels = format!("filter_requests_total{{filter=\"web\",result=\"{result}\"}} 1");
      assert!(page.contains(&labels), "{labels} in {page}");
    }
    let mut text = String::new();
    for _ in 0..200 {
      text = std::fs::read_to_string(&log.0).expect("the log");
      if text.lines().count() == 2 {
        break;
      }
      sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(text.lines().count(), 2, "{text}");
    assert!(text.contains("\"would_refuse\":true"), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
  }

  #[tokio::test]
  async fn bodies_are_read_up_to_their_limit() {
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    let more = format!("{BLOCK}\nbody_kb = 16");
    let backend = backend().await;
    let (_gateway, web) = start(config(backend, USE, &more)).await;
    let attack = ATTACK.trim_start_matches('?');
    let got = ask(web, "POST /", form, "text=hello").await;
    assert_eq!((got.status.as_str(), got.text.as_str()), ("200", "got 10"));
    assert_eq!(ask(web, "POST /", form, attack).await.status, "403");
    // Long enough for a thread of its own.
    let words = "text=".to_owned() + &"some+words+".repeat(1000);
    let got = ask(web, "POST /", form, &words).await;
    assert_eq!(
      (got.status.as_str(), got.text.as_str()),
      ("200", "got 11005")
    );
    let got = ask(web, "POST /", form, &format!("{words}&{attack}")).await;
    assert_eq!(got.status, "403");
    let long = "text=".to_owned() + &"some+words+".repeat(3000);
    assert_eq!(ask(web, "POST /", form, &long).await.status, "413");
    assert_eq!(ask(web, "POST /seen", form, &long).await.status, "200");
    let more = format!("{more}\nlonger = 'pass'");
    let (_gateway, web) = start(config(backend, TELL, &more)).await;
    let got = ask(web, "POST /", form, &long).await;
    assert_eq!(
      (got.status.as_str(), got.text.as_str()),
      ("200", "got 33005")
    );
    assert_eq!(got.header("x-filter").trim(), "unread 0");
    // All but the body is looked at.
    let got = ask(web, &format!("POST /{ATTACK}"), form, &long).await;
    assert_eq!(got.status, "403");
  }

  #[tokio::test]
  async fn a_request_waits_only_so_long_for_the_filter() {
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    let long = "text=".to_owned() + &"some+words+".repeat(50_000);
    let backend = backend().await;
    let more = format!("{BLOCK}\nwait_ms = 1");
    let (_gateway, web) = start(config(backend, TELL, &more)).await;
    assert_eq!(ask(web, "POST /", form, &long).await.status, "503");
    assert_eq!(ask(web, "POST /seen", form, &long).await.status, "200");
    let (_gateway, web) = start(config(backend, TELL, BLOCK)).await;
    let got = ask(web, "POST /", form, &long).await;
    let told = (got.status.as_str(), got.header("x-filter").trim());
    assert_eq!(told, ("200", "clean 0"));
  }

  #[tokio::test]
  async fn an_exception_counts_from_the_next_config() {
    let backend = backend().await;
    let (gateway, web) = start(config(backend, USE, BLOCK)).await;
    let there = format!("GET /report{ATTACK}");
    assert_eq!(status(web, &there).await, "403");
    let more = format!("{BLOCK}\nexcept = [{{ path = '/report', field = 'value.id' }}]");
    let next = config(backend, USE, &more);
    gateway.apply(next).await.expect("applied");
    assert_eq!(status(web, &there).await, "200");
    assert_eq!(status(web, &format!("GET /other{ATTACK}")).await, "403");
    assert_eq!(status(web, &there.replace("id=", "name=")).await, "403");
  }

  #[tokio::test]
  async fn an_answer_that_leaks_is_held_back() {
    let backend = serve(|head, _| {
      let text = if head.contains("/broken") {
        "You have an error in your SQL syntax; check the manual that corresponds to your MySQL \
         server version for the right syntax to use near 'x' at line 1"
      } else {
        "a page about SQL"
      };
      let packs = head.to_ascii_lowercase().contains("accept-encoding");
      let headers = format!("Content-Type: text/html\r\nX-May-Pack: {packs}\r\n");
      (headers, text.to_owned())
    })
    .await;
    let packs = "Accept-Encoding: gzip\r\n";
    let (_gateway, web) = start(config(backend, USE, BLOCK)).await;
    let got = ask(web, "GET /broken", packs, "").await;
    let told = (got.status.as_str(), got.header("x-may-pack"));
    assert_eq!(told, ("200", "true"));
    let more = format!("{BLOCK}\nanswers = {{}}");
    let (_gateway, web) = start(config(backend, USE, &more)).await;
    let got = ask(web, "GET /", packs, "").await;
    let told = (got.status.as_str(), got.header("x-may-pack"));
    assert_eq!(told, ("200", "false"));
    assert_eq!(got.text, "a page about SQL");
    let got = ask(web, "GET /broken", "", "").await;
    assert_eq!(got.status, "502");
    assert!(!got.text.contains("syntax"));
    assert_eq!(status(web, "GET /seen/broken").await, "200");
  }

  #[tokio::test]
  async fn requests_have_to_fit_the_description() {
    let api = File::new(
      r#"{ "openapi": "3.1.0", "info": { "title": "Shop", "version": "1" }, "paths": {
        "/orders/{id}": { "get": { "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "integer" } }
        ], "responses": {} } },
        "/orders": { "post": { "requestBody": { "required": true, "content": {
          "application/json": { "schema": { "type": "object", "required": ["count"],
            "additionalProperties": false,
            "properties": { "count": { "type": "integer", "maximum": 9 } } } }
        } }, "responses": {} } } } }"#,
    );
    let more = format!("{BLOCK}\napi = {{ file = '{}' }}", api.name());
    let (_gateway, web) = start(config(backend().await, USE, &more)).await;
    assert_eq!(status(web, "GET /orders/7").await, "200");
    assert_eq!(status(web, "GET /orders/seven").await, "400");
    assert_eq!(status(web, "GET /admin").await, "404");
    assert_eq!(status(web, "DELETE /orders").await, "405");
    let json = "Content-Type: application/json\r\n";
    for (body, wanted) in [
      (r#"{"count":3}"#, "200"),
      (r#"{"count":30}"#, "400"),
      (r#"{"count":3,"is_admin":true}"#, "400"),
      (r#"{"count":3"#, "400"),
    ] {
      let got = ask(web, "POST /orders", json, body).await;
      assert_eq!(got.status, wanted, "{body}");
    }
  }

  #[tokio::test]
  async fn a_bot_has_to_be_who_it_says() {
    let more = "[[filters]]\nname = 'web'\n[[bots]]\nname = 'all'\nwork_bits = 8\nknown = [\
                { name = 'finder', agent = 'Finder/', networks = ['127.0.0.0/8'] },\
                { name = 'seeker', agent = 'Seeker/', networks = ['192.0.2.0/24'] }]";
    let rules = "{ bots = 'all' }, { answer_headers = { set = { x-bot = '${bot}' } } }";
    let (_gateway, web) = start(config(backend().await, rules, more)).await;
    let page = |agent: &str, more: &str| {
      let headers = format!("User-Agent: {agent}\r\nAccept: text/html\r\n{more}");
      async move { visit(web, "GET /", &headers, "").await }
    };
    let got = page("Finder/2.1", "").await;
    let told = (got.status.as_str(), got.header("x-bot"));
    assert_eq!(told, ("200", "finder"));
    let got = page("Seeker/2.1", "").await;
    assert_eq!(got.status, "403");
    assert!(!got.text.contains("<script>"));
    let got = page("Mozilla/5.0", "").await;
    assert_eq!(got.status, "403");
    assert_eq!(got.header("cache-control"), "no-store");
    let cookie = solve(&got.text);
    let got = page("Mozilla/5.0", &format!("Cookie: visit={cookie}\r\n")).await;
    let told = (got.status.as_str(), got.header("x-bot"));
    assert_eq!(told, ("200", ""));
    let other = cookie.replace('.', "1.");
    let got = page("Mozilla/5.0", &format!("Cookie: visit={other}\r\n")).await;
    assert_eq!(got.status, "403");
  }

  /// What the script of the page does.
  fn solve(page: &str) -> String {
    let after = |text: &str| page.split_once(text).map_or("", |(_, rest)| rest);
    let riddle = after("firstWord(\"").split_once(":\"");
    let (riddle, _) = riddle.expect("a riddle");
    let until = after("document.cookie = \"visit=").split_once('.');
    let (until, _) = until.expect("a time");
    let fits = |number: &u32| {
      let hash = digest(&SHA256, format!("{riddle}:{number}").as_bytes());
      hash.as_ref().first() == Some(&0)
    };
    let number = (0..100_000).find(fits).expect("an answer");
    format!("{until}.{number}")
  }

  #[tokio::test]
  async fn explain_asks_the_filter_too() {
    let (gateway, _) = start(config(backend().await, USE, BLOCK)).await;
    let ask = |url: String| {
      let question = Question {
        method: http::Method::GET,
        url: url.parse().expect("an address"),
        headers: HeaderMap::new(),
        client: None,
      };
      gateway.explain(question).expect("an answer").join("\n")
    };
    let text = ask(format!("http://a.test/{ATTACK}"));
    assert!(text.contains("rule 942") && text.contains("403"), "{text}");
    let text = ask("http://a.test/?id=7".to_owned());
    assert!(!text.contains("403"), "{text}");
  }
}
