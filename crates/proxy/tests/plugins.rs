//! Plugins in a real gateway. What the plugin does is in `crates/plugin-host/tests/plugin`.
#![cfg(test)]

mod tests {
  use std::fs;
  use std::net::SocketAddr;
  use std::path::{Path, PathBuf};
  use std::sync::Arc;
  use std::time::Duration;

  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::{sleep, timeout};

  const SOON: Duration = Duration::from_secs(20);

  fn wasm() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../plugin-host/tests/plugin.wasm")
  }

  /// Reads one message of HTTP with its body, if it says how long it is.
  async fn read(stream: &mut TcpStream) -> String {
    let mut text = String::new();
    let mut buffer = [0; 4096];
    loop {
      if let Some((head, body)) = text.split_once("\r\n\r\n") {
        let head = head.to_ascii_lowercase();
        let length = head.split("content-length: ").nth(1);
        let length = length.and_then(|rest| rest.split("\r\n").next()?.parse().ok());
        let is_chunked = head.contains("chunked") && !body.ends_with("0\r\n\r\n");
        if !is_chunked && body.len() >= length.unwrap_or(0) {
          return text;
        }
      }
      match stream.read(&mut buffer).await {
        Ok(count) if count > 0 => text.push_str(&String::from_utf8_lossy(&buffer[..count])),
        _ => return text,
      }
    }
  }

  /// Answers with the request that it got. With an upgrade or `raw`, it sends back what comes.
  async fn echo(raw: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
          if !raw {
            let request = read(&mut stream).await;
            if !request.to_ascii_lowercase().contains("upgrade: websocket") {
              let length = request.len();
              let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{request}");
              let _ = stream.write_all(answer.as_bytes()).await;
              return;
            }
            let has_extensions = request.contains("permessage-deflate");
            let answer = format!(
              "HTTP/1.1 101 X\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\
               X-Extensions: {has_extensions}\r\n\r\n"
            );
            let _ = stream.write_all(answer.as_bytes()).await;
          }
          let (mut from, mut to) = stream.split();
          let _ = tokio::io::copy(&mut from, &mut to).await;
        });
      }
    });
    address
  }

  async fn start(plugin: &str, rules: &str, more: &str) -> (Arc<Gateway>, SocketAddr) {
    let (echo, raw) = (echo(false).await, echo(true).await);
    // Both listen on the same IP, because macOS has no other one by default.
    let free = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let stream = free.local_addr().expect("an address");
    drop(free);
    let text = format!(
      r#"
      {more}
      [[plugins]]
      name = "test"
      {plugin}
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      rules = [{rules}]
      routes = [{{ path = "/", pool = "echo" }}]
      [[streams]]
      name = "raw"
      listen = "{stream}"
      pool = "raw"
      rules = [{{ plugin = "test" }}]
      [[pools]]
      name = "echo"
      servers = ["{echo}"]
      [[pools]]
      name = "raw"
      servers = ["{raw}"]
      "#
    );
    let gateway = Gateway::start(Config::parse(&text).expect("a config")).await;
    let gateway = gateway.expect("a gateway");
    let addresses = gateway.addresses().await;
    let mut addresses = addresses.into_iter();
    let web = addresses.find(|one| *one != stream);
    (gateway, web.expect("an address"))
  }

  async fn start_file(settings: &str, more: &str, rules: &str) -> (Arc<Gateway>, SocketAddr) {
    let plugin = format!(
      "file = {:?}\nfacts = {{ who = \"${{client}}\" }}\npools = [\"echo\"]\n{more}\n\
       settings = {{ steps = \"{settings}\" }}",
      wasm()
    );
    start(&plugin, rules, "").await
  }

  async fn ask(address: SocketAddr, path: &str, body: &str) -> String {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let length = body.len();
    let head = format!("POST {path} HTTP/1.1\r\nHost: a.test\r\nX-Secret: 1\r\n");
    let request = format!("{head}Connection: close\r\nContent-Length: {length}\r\n\r\n{body}");
    stream.write_all(request.as_bytes()).await.expect("sent");
    timeout(SOON, read(&mut stream)).await.expect("in time")
  }

  const ALWAYS: &str = r#"{ plugin = "test" }"#;

  #[tokio::test]
  async fn a_plugin_changes_and_answers_requests() {
    let (_gateway, web) = start_file("", "", ALWAYS).await;
    let got = ask(web, "/old", "hello").await;
    assert!(got.contains("POST /new?by=plugin HTTP/1.1"), "{got}");
    assert!(got.contains("x-plugin: yes") && !got.contains("x-secret"));
    let got = ask(web, "/other//x", "").await;
    assert!(got.contains("POST /other//x HTTP/1.1"), "{got}");
    let got = ask(web, "/answer", "").await;
    assert!(got.starts_with("HTTP/1.1 200") && got.ends_with("no backend"));
    assert!(got.contains("x-from: plugin"), "{got}");
    let got = ask(web, "/fact?who", "").await;
    assert!(got.ends_with("127.0.0.1"), "{got}");
    let got = ask(web, "/call?echo", "").await;
    assert!(got.contains("GET /called HTTP/1.1"), "{got}");
    assert!(got.contains("x-by: plugin") && got.contains("host: echo"));
    let got = ask(web, "/choose?echo", "").await;
    assert!(got.contains("POST /choose?echo"), "{got}");
  }

  #[tokio::test]
  async fn a_new_body_gets_a_new_length() {
    let (_gateway, web) = start_file("", "", ALWAYS).await;
    let got = ask(web, "/body", "hello").await;
    assert!(got.ends_with("\r\n\r\nHELLO"), "{got}");
    let (_gateway, web) = start_file("request-body answer-body", "", ALWAYS).await;
    let got = ask(web, "/x", "hello").await;
    let left = ask(web, "/leave", "hello").await;
    assert!(left.ends_with("hello"), "{left}");
    // The backend sends back what it got, and that goes through the plugin again.
    assert!(
      got.contains("HELLO") && got.contains("!") && got.contains('?'),
      "{got}"
    );
    assert!(got.contains("transfer-encoding: chunked"), "{got}");
    assert!(!got.to_lowercase().contains("content-length"), "{got}");
  }

  #[tokio::test]
  async fn plugins_see_answers_in_both_kinds_of_rules() {
    let late = r#"{ when = "status == 200", plugin = "test" }"#;
    for rules in [ALWAYS, late] {
      let (_gateway, web) = start_file("answer-head", "", rules).await;
      let got = ask(web, "/x", "").await;
      assert!(got.contains("x-answer: 200"), "{rules}: {got}");
    }
    let never = r#"{ when = "status == 404", plugin = "test" }"#;
    let (_gateway, web) = start_file("answer-head", "", never).await;
    assert!(!ask(web, "/x", "").await.contains("x-answer"));
  }

  #[tokio::test]
  async fn the_config_says_what_a_failure_means() {
    let (_gateway, web) = start_file("", "", ALWAYS).await;
    let got = ask(web, "/half", "").await;
    assert!(got.starts_with("HTTP/1.1 500"), "{got}");
    let (_gateway, web) = start_file("", "on_failure = \"pass\"", ALWAYS).await;
    let got = ask(web, "/half", "hello").await;
    assert!(got.starts_with("HTTP/1.1 200") && got.ends_with("hello"));
    assert!(
      got.contains("x-secret") && !got.contains("x-plugin"),
      "{got}"
    );
  }

  #[tokio::test]
  async fn plugins_read_messages_of_a_websocket() {
    for (settings, has_extensions, wanted) in [
      ("messages", false, &b"\x81\x02HI"[..]),
      ("", true, b"\x81\x82\0\0\0\0hi"),
    ] {
      let (_gateway, web) = start_file(settings, "", ALWAYS).await;
      let mut stream = TcpStream::connect(web).await.expect("a connection");
      let request = "GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: a\r\n\
         Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
      stream.write_all(request.as_bytes()).await.expect("sent");
      let head = timeout(SOON, read(&mut stream)).await.expect("in time");
      assert!(head.starts_with("HTTP/1.1 101"), "{head}");
      let wanted_head = format!("x-extensions: {has_extensions}");
      assert!(head.to_ascii_lowercase().contains(&wanted_head), "{head}");
      let frame = b"\x81\x82\0\0\0\0hi";
      stream.write_all(frame).await.expect("sent");
      let mut got = vec![0; wanted.len()];
      let all = timeout(SOON, stream.read_exact(&mut got)).await;
      all.expect("in time").expect("a message");
      assert_eq!(got, wanted);
    }
  }

  #[tokio::test]
  async fn plugins_change_bytes_of_a_connection() {
    for (settings, wanted) in [("bytes", "HELLO"), ("", "hello")] {
      let (gateway, web) = start_file(settings, "", "").await;
      let addresses = gateway.addresses().await;
      let mut addresses = addresses.into_iter();
      let raw = addresses.find(|one| *one != web);
      let mut stream = TcpStream::connect(raw.expect("an address"))
        .await
        .expect("a connection");
      stream.write_all(b"hello").await.expect("sent");
      stream.shutdown().await.expect("closed");
      let mut got = String::new();
      let all = timeout(SOON, stream.read_to_string(&mut got)).await;
      all.expect("in time").expect("bytes");
      assert_eq!(got, wanted);
    }
  }

  #[tokio::test]
  async fn a_new_file_takes_over_and_a_broken_one_does_not() {
    let folder = std::env::temp_dir().join(format!("limentin-reload-{}", std::process::id()));
    fs::create_dir_all(&folder).expect("a folder");
    let file = folder.join("plugin.wasm");
    fs::copy(wasm(), &file).expect("a copy");
    let word = folder.join("word");
    fs::write(&word, "one").expect("a file");
    let plugin = format!("file = {file:?}\nfiles = {{ word = {word:?} }}");
    let (_gateway, web) = start(&plugin, ALWAYS, "").await;
    assert!(ask(web, "/file?word", "").await.ends_with("one"));
    fs::write(&word, "second").expect("a file");
    let changed = async {
      while !ask(web, "/file?word", "").await.ends_with("second") {
        sleep(Duration::from_millis(100)).await;
      }
    };
    timeout(SOON, changed).await.expect("the new file");
    fs::write(&file, "nonsense").expect("a file");
    sleep(Duration::from_secs(6)).await;
    assert!(ask(web, "/file?word", "").await.ends_with("second"));
    let _ = fs::remove_dir_all(folder);
  }

  #[tokio::test]
  async fn an_unsigned_plugin_is_refused() {
    let folder = std::env::temp_dir().join(format!("limentin-signed-{}", std::process::id()));
    fs::create_dir_all(&folder).expect("a folder");
    let key = folder.join("key.pem");
    fs::write(&key, "").expect("a file");
    let text = format!(
      r#"
      plugin_signers = [{key:?}]
      [[plugins]]
      name = "test"
      file = {:?}
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      routes = [{{ path = "/", pool = "a" }}]
      [[pools]]
      name = "a"
      servers = ["127.0.0.1:1"]
      "#,
      wasm()
    );
    let config = Config::parse(&text).expect("a config");
    let error = Gateway::start(config)
      .await
      .map(drop)
      .expect_err("no signature");
    assert!(error.contains("plugin.wasm.sig"), "{error}");
    let _ = fs::remove_dir_all(folder);
  }

  /// Says what the rest of a request to it wants: `/say` in the path is what it answers.
  async fn service(said: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let question = read(&mut stream).await;
        let has_all = question.contains(r#""version":1"#)
          && question.contains(r#""body":"aGVsbG8=""#)
          && question.contains(r#""who":"127.0.0.1""#);
        let status = if has_all { "200" } else { "400" };
        let length = said.len();
        let answer = format!("HTTP/1.1 {status} X\r\nContent-Length: {length}\r\n\r\n{said}");
        let _ = stream.write_all(answer.as_bytes()).await;
      }
    });
    address
  }

  #[tokio::test]
  async fn a_service_can_do_the_same() {
    for (said, wanted) in [
      (r#"{"path":"/by-service","body":"SGk="}"#, "/by-service"),
      (r#"{"answer":{"status":403}}"#, "HTTP/1.1 403"),
      ("nonsense", "HTTP/1.1 500"),
    ] {
      let address = service(said).await;
      let plugin = "facts = { who = \"${client}\" }\n\
        service = { pool = \"service\", path = \"/\", steps = [\"request\"], body_bytes = 9 }";
      let more = format!("[[pools]]\nname = \"service\"\nservers = [\"{address}\"]\n");
      let echo = echo(false).await;
      let text = format!(
        r#"
        [[plugins]]
        name = "test"
        {plugin}
        {more}
        [[virtual_servers]]
        name = "web"
        listen = "127.0.0.1:0"
        rules = [{ALWAYS}]
        routes = [{{ path = "/", pool = "echo" }}]
        [[pools]]
        name = "echo"
        servers = ["{echo}"]
        "#
      );
      let gateway = Gateway::start(Config::parse(&text).expect("a config")).await;
      let gateway = gateway.expect("a gateway");
      let web = gateway.addresses().await[0];
      let got = ask(web, "/x", "hello").await;
      assert!(got.contains(wanted), "{said}: {got}");
      let too_long = ask(web, "/x", "more than nine").await;
      assert!(too_long.starts_with("HTTP/1.1 500"), "{too_long}");
    }
  }
}
