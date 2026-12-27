//! What a real gateway tells about its requests: logs, metrics, traces, captures and explanations.
#![cfg(test)]

mod tests {
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::Arc;
  use std::time::Duration;

  use http::HeaderMap;
  use limentin_config::{Condition, Config};
  use limentin_proxy::{Gateway, Question};
  use serde_json::Value;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
  use tokio::time::timeout;

  /// Answers every request with `hello`, and returns them.
  async fn backend() -> (SocketAddr, UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    let (sender, receiver) = unbounded_channel();
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let sender = sender.clone();
        tokio::spawn(async move {
          let mut text = String::new();
          let mut buffer = [0; 65_536];
          loop {
            let count = stream.read(&mut buffer).await.unwrap_or(0);
            text.push_str(&String::from_utf8_lossy(&buffer[..count]));
            let head = text
              .split("\r\n\r\n")
              .next()
              .unwrap_or("")
              .to_ascii_lowercase();
            let length = head.split("content-length: ").nth(1);
            let length = length.and_then(|rest| rest.split("\r\n").next()?.parse().ok());
            if count == 0 || text.len() >= head.len() + 4 + length.unwrap_or(0) {
              break;
            }
          }
          let _ = sender.send(text);
          let answer = "HTTP/1.1 200 OK\r\nX-Secret: 1\r\nSet-Cookie: a=b\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
          let _ = stream.write_all(answer.as_bytes()).await;
        });
      }
    });
    (address, receiver)
  }

  struct Setup {
    gateway: Arc<Gateway>,
    address: SocketAddr,
    main: UnboundedReceiver<String>,
    collector: UnboundedReceiver<String>,
    file: PathBuf,
  }

  async fn setup(test: &str) -> Setup {
    let (main, main_got) = backend().await;
    let (collector, collector_got) = backend().await;
    let file = std::env::temp_dir().join(format!("limentin-{}-{test}", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let text = format!(
      r#"
      trusted_proxies = ["127.0.0.1"]
      metrics = {{ listen = "127.0.0.1:0" }}
      traces = {{ pool = "collector", service = "edge" }}

      [[access_logs]]
      file = {file:?}
      line = '${{virtual_server}} ${{method}} ${{sent_path}}?${{query}} ${{status}} ${{bytes_sent}} ${{finished}} ${{header.authorization}}'

      [[tables]]
      name = "friends"
      by = "${{client}}"
      kind = "network"
      entries = {{ "10.0.0.0/8" = "yes" }}

      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      hosts = ["a.com", "*.b.com"]
      visitor_cookie = "uid"
      rules = [
        {{ when = "path ~ '^/old/(.*)'", rewrite = "/new/${{1}}" }},
        {{ when = "table.friends == 'yes'", headers = {{ set = {{ X-Friend = "${{client}}" }} }} }},
        {{ when = "status == 404", answer = {{ status = 404, text = "gone" }} }},
      ]
      routes = [
        {{ path = "/new", pool = "main", strip_prefix = true }},
        {{ path = "/closed", rules = [{{ answer = {{ status = 403 }} }}] }},
      ]

      [[pools]]
      name = "main"
      servers = ["{main}"]

      [[pools]]
      name = "collector"
      servers = ["{collector}"]
      "#
    );
    let gateway = Gateway::start(Config::parse(&text).expect("a config"));
    let gateway = gateway.await.expect("a gateway");
    let address = gateway.addresses().await[0];
    Setup {
      gateway,
      address,
      main: main_got,
      collector: collector_got,
      file,
    }
  }

  async fn ask(address: SocketAddr, head: &str) -> String {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let request = format!("{head}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("a write");
    let mut all = Vec::new();
    let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut all)).await;
    String::from_utf8_lossy(&all).into_owned()
  }

  #[tokio::test]
  async fn a_line_for_every_request_whatever_becomes_of_it() {
    let all = setup("lines").await;
    let secret = "\r\nAuthorization: Bearer x";
    for head in [
      format!("GET /old/x?a=1&token=y HTTP/1.1\r\nHost: a.com{secret}"),
      "GET /nowhere HTTP/1.1\r\nHost: x.b.com".to_owned(),
      "HEAD /closed HTTP/1.1\r\nHost: a.com".to_owned(),
      "GET / HTTP/1.1\r\nHost: other.com".to_owned(),
      "GET /../x HTTP/1.1\r\nHost: a.com".to_owned(),
    ] {
      ask(all.address, &head).await;
    }
    all.gateway.stop().await;
    let text = std::fs::read_to_string(&all.file).expect("a log");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
      lines,
      [
        "web GET /old/x?a=1&token=*** 200 5 yes ***",
        "web GET /nowhere? 404 4 yes ",
        "web HEAD /closed? 403 0 yes ",
        " GET /? 404 23 yes ",
        " GET /../x? 400 43 yes ",
      ]
    );
    let _ = std::fs::remove_file(&all.file);
  }

  #[tokio::test]
  async fn says_what_was_wrong_with_the_server_but_not_to_the_client() {
    let file = std::env::temp_dir().join(format!("limentin-{}-why", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let text = format!(
      r#"
      access_logs = [{{ file = {file:?} }}]
      pools = [{{ name = "main", servers = ["127.0.0.1:1"], passive = {{ failures = 1 }} }}]
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      routes = [{{ path = "/", pool = "main" }}]
      "#
    );
    let gateway = Gateway::start(Config::parse(&text).expect("a config"));
    let gateway = gateway.await.expect("a gateway");
    let address = gateway.addresses().await[0];
    let answer = ask(address, "GET /a HTTP/1.1\r\nHost: a.com").await;
    assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
    assert!(!answer.contains("127.0.0.1"), "{answer}");
    let status = gateway.status();
    let trouble = &status.pools[0].servers[0].last_trouble;
    let trouble = trouble.as_ref().expect("the server is not there");
    assert!(trouble.what.contains("refused"), "{}", trouble.what);
    let question = Question {
      method: http::Method::GET,
      url: "http://a.com/a".parse().expect("an address"),
      headers: HeaderMap::new(),
      client: None,
    };
    let story = gateway.explain(question).expect("an answer").join("\n");
    assert!(story.contains("  127.0.0.1:1 is paused: "), "{story}");
    assert!(story.ends_with("  no server of it is up"), "{story}");
    gateway.stop().await;
    let line = std::fs::read_to_string(&file).expect("a log");
    std::fs::remove_file(&file).expect("a file");
    let line: Value = serde_json::from_str(line.trim()).expect("a line of JSON");
    let why = line["why"].as_str().expect("the server is not there");
    assert!(
      why.starts_with("127.0.0.1:1: ") && why.contains("refused"),
      "{why}"
    );
  }

  #[tokio::test]
  async fn metrics_and_traces() {
    let mut all = setup("numbers").await;
    let parent = "traceparent: 00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    let head = format!("GET /new HTTP/1.1\r\nHost: a.com\r\n{parent}");
    assert!(ask(all.address, &head).await.starts_with("HTTP/1.1 200"));
    let got = all.main.recv().await.expect("a request");
    let sent = got.split("traceparent: ").nth(1).expect("a trace");
    let sent: Vec<&str> = sent
      .split("\r\n")
      .next()
      .expect("a line")
      .split('-')
      .collect();
    assert_eq!(
      (sent[1], sent[3]),
      ("0af7651916cd43dd8448eb211c80319c", "01")
    );
    let told = timeout(Duration::from_secs(5), all.collector.recv()).await;
    let told = told.expect("soon enough").expect("a message");
    assert!(told.starts_with("POST /v1/traces HTTP/1.1\r\n"));
    let json = told.split("\r\n\r\n").nth(1).expect("a body");
    let json: Value = serde_json::from_str(json).expect("JSON");
    let spans = &json["resourceSpans"][0]["scopeSpans"][0]["spans"];
    let (client, server) = (&spans[0], &spans[1]);
    assert_eq!(client["spanId"], sent[2]);
    assert_eq!(client["parentSpanId"], server["spanId"]);
    assert_eq!(server["parentSpanId"], "b7ad6b7169203331");
    assert_eq!(server["name"], "GET /new");

    let metrics = all.gateway.metrics_address().await.expect("an address");
    let page = ask(metrics, "GET /metrics HTTP/1.1\r\nHost: a").await;
    for line in [
      "limentin_answers_total{virtual_server=\"web\",status=\"2xx\"} 1\n",
      "limentin_request_seconds_count{virtual_server=\"web\"} 1\n",
      "limentin_answer_bytes_total{virtual_server=\"web\"} 5\n",
    ] {
      assert!(page.contains(line), "{line}{page}");
    }
    assert!(page.contains("limentin_server_up{pool=\"main\""), "{page}");
    let _ = std::fs::remove_file(&all.file);
  }

  #[tokio::test]
  async fn visitors_keep_their_name() {
    let all = setup("visitors").await;
    let head = "GET /new HTTP/1.1\r\nHost: a.com";
    let answer = ask(all.address, head).await;
    let cookie = answer.split("uid=").nth(1).expect("a cookie");
    let id = cookie.split(';').next().expect("a value");
    assert_eq!(id.len(), 32);
    let again = ask(all.address, &format!("{head}\r\nCookie: uid={id}")).await;
    assert!(!again.contains("uid="));
    let forged = ask(all.address, &format!("{head}\r\nCookie: uid=admin")).await;
    assert!(forged.contains("uid="));
    let _ = std::fs::remove_file(&all.file);
  }

  #[tokio::test]
  async fn captures_what_was_asked_for() {
    let all = setup("capture").await;
    let when = Condition::parse("path starts_with '/new'").expect("a condition");
    let mut captured = all.gateway.capture(Some(when), 1, true);
    ask(all.address, "GET /closed HTTP/1.1\r\nHost: a.com").await;
    let post = "POST /old/x?key=1 HTTP/1.1\r\nHost: a.com\r\nCookie: c=d\r\nContent-Length: 0";
    ask(all.address, post).await;
    let text = captured.recv().await.expect("a request");
    assert!(captured.recv().await.is_none(), "one was asked for");
    let json: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(json["request"]["path"], "/old/x");
    assert_eq!(json["request"]["query"], "key=***");
    assert_eq!(json["request"]["headers"]["cookie"], "***");
    assert_eq!(json["to_backend"]["path"], "/x?key=***");
    assert_eq!(json["answer"]["status"], 200);
    assert_eq!(json["answer"]["headers"]["set-cookie"], "***, ***");
    assert_eq!(json["answer"]["body"], "hello");
    let _ = std::fs::remove_file(&all.file);
  }

  #[tokio::test]
  async fn explains_without_sending_anything() {
    let mut all = setup("explain").await;
    let explain = |url: &str, client: Option<&str>| {
      let question = Question {
        method: http::Method::GET,
        url: url.parse().expect("an address"),
        headers: HeaderMap::new(),
        client: client.map(|client| client.parse().expect("an address")),
      };
      all.gateway.explain(question).expect("an answer").join("\n")
    };
    let story = explain("http://x.b.com/old/%61?q=1", Some("10.1.1.1"));
    for line in [
      "the rules see the path /old/a",
      "virtual server web takes it, because of *.b.com",
      "virtual server web: rule 1: yes: path ~ '^/old/(.*)'",
      "    path is \"/old/a\"",
      "    the path is now /new/a",
      "virtual server web: rule 2: yes: table.friends == 'yes'",
      "    set the request header x-friend to \"10.1.1.1\"",
      "route /new takes the path /new/a",
      "pool main gets GET /a?q=1 (without /new in front)",
      "once there is an answer, virtual server web: rule 3 may answer with status 404: status == 404",
    ] {
      assert!(
        story.lines().any(|other| other == line),
        "{line}\n\n{story}"
      );
    }
    let story = explain("http://a.com/closed", None);
    assert!(
      story.contains("rule 2: no: table.friends == 'yes'\n    table.friends is \"\""),
      "{story}"
    );
    assert!(
      story.contains("the gateway answers with status 403"),
      "{story}"
    );
    assert!(explain("http://c.com/", None).ends_with("status 404"));
    assert!(all.main.try_recv().is_err());
    let _ = std::fs::remove_file(&all.file);
  }
}
