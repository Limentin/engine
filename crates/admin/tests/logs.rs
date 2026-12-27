//! Where the logs of a whole gateway go. One test, because a program has only one place for what it
//! says about itself.

#[cfg(test)]
mod tests {
  use std::net::SocketAddr;
  use std::path::Path;
  use std::time::Duration;

  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use serde_json::Value;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpStream;
  use tokio::time::timeout;

  async fn ask(address: SocketAddr, host: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("a write");
    let mut all = Vec::new();
    let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut all)).await;
    String::from_utf8_lossy(&all).into_owned()
  }

  fn config(folder: &Path, more: &str) -> Config {
    let folder = folder.display();
    let text = format!(
      r#"
      error_logs = [
        {{ file = "{folder}/all", json = true, write = "sync" }},
        {{ file = "{folder}/b", level = "error", virtual_servers = "b" }},
      ]
      access_logs = [{{ file = "{folder}/${{host}}.log", line = "${{status}}" }}]
      virtual_servers = [
        {{ name = "a", listen = "127.0.0.1:0", hosts = ["a.com"], routes = [
          {{ path = "/", pool = "dead" }},
          {{ path = "/no", rules = [{{ limit = "one" }}, {{ answer = {{ status = 200 }} }}] }},
        ] }},
        {{ name = "b", listen = "127.0.0.1:0", hosts = ["b.com"], routes = [{{ path = "/", pool = "dead" }}] }},
      ]
      limiters = [{{ name = "one", by = "${{client}}", requests = 1, seconds = 60 }}]
      pools = [{{ name = "dead", servers = ["127.0.0.1:1"], passive = {{ failures = 0 }} }}]
      {more}
      "#
    );
    Config::parse(&text).expect("a config")
  }

  #[tokio::test]
  async fn every_log_gets_what_belongs_to_it() {
    let folder = std::env::temp_dir().join(format!("limentin-logs-of-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    let read = |name: &str| std::fs::read_to_string(folder.join(name)).unwrap_or_default();
    let gateway = Gateway::start(config(&folder, "")).await;
    let gateway = gateway.expect("a gateway");
    let address = gateway.addresses().await[0];

    let answer = ask(address, "a.com", "/x?token=secret").await;
    assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
    for _ in 0..2 {
      ask(address, "a.com", "/no").await;
    }
    ask(address, "b.com", "/y").await;
    // Written at once, so it is there before the answer has ended.
    let all = read("all");
    let all: Vec<Value> = all
      .lines()
      .map(|line| serde_json::from_str(line).expect("JSON"))
      .collect();
    let of = |path: &str| {
      let mut lines = all.iter();
      let is_it = |line: &&Value| line["request"].as_str().is_some_and(|it| it.contains(path));
      lines.find(is_it).expect(path)
    };
    assert_eq!(
      (&of("/x")["level"], &of("/x")["status"]),
      (&"error".into(), &502.into())
    );
    let why = of("/x")["message"].as_str().expect("a reason");
    assert!(why.contains("refused"), "{why}");
    assert_eq!(of("/x")["request"], "GET /x?token=*** HTTP/1.1");
    assert_eq!(of("/no")["level"], "warn");
    let says = |text: &str| {
      let mut messages = all.iter().filter_map(|line| line["message"].as_str());
      messages.any(|message| message.contains(text))
    };
    assert!(says("listening on 127.0.0.1"), "{all:?}");

    // Another config while it runs: the same logs go on, and none of their lines is lost.
    let addresses = gateway.addresses().await;
    let same = config(&folder, "limits = { connections = 99 }");
    gateway.apply(same).await.expect("the new config");
    let address = *gateway.addresses().await.first().expect("an address");
    assert_eq!(address, addresses[0]);
    ask(address, "b.com", "/z").await;
    ask(address, "a.com", "/z").await;
    gateway.stop().await;
    let of_b = read("b");
    assert_eq!(of_b.lines().count(), 2, "{of_b}");
    assert!(of_b.contains("[error] ") && of_b.contains(", virtual_server: b, "));
    assert_eq!(
      (read("a.com.log"), read("b.com.log")),
      ("502\n200\n429\n502\n".into(), "502\n502\n".into())
    );
    let _ = std::fs::remove_dir_all(folder);
  }
}
