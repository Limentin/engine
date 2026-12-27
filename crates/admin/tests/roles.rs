//! The config API over a route of the gateway: who may do what, and what is written down.
#![cfg(test)]

mod tests {
  use std::fs;
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::Arc;

  use http::Method;
  use limentin_admin::{Admin, call, open};
  use serde_json::Value;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpStream;

  struct Folder(PathBuf);

  impl Drop for Folder {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  /// Names with the SHA-256 of their keys, such as `key-of-vera`.
  const KEYS: &str = "\
vera:9951e3a9d34bd86a2b187789e2ac80c2ed4afb94d1e882cea3d397c2ec483031\n\
omar:4e0a5972ec3351ed6b50bc46853931813072ac75aff9d56e18d989fdd84c4464\n\
adam:26144d9a6f9b50837096ddd1bd9c6695729aa6031cb9929a4fe79701f0f84567\n\
nora:ee59356dbefcda134b153248832d9c957993c600b2fbd4f2d3d7618bcc85b255\n\
";

  const CONFIG: &str = r#"
[admin]
socket = "FOLDER/api"
change_log = "FOLDER/changes"
users = [
  { name = "vera", role = "viewer" },
  { name = "omar", role = "operator" },
  { name = "adam", role = "admin" },
]

[[api_keys]]
name = "people"
file = "FOLDER/keys"

[[virtual_servers]]
name = "api"
listen = "127.0.0.1:0"
rules = [{ when = "path != '/open'", api_key = "people" }]
routes = [{ path = "/", admin = true }]

[[pools]]
name = "web"
servers = ["127.0.0.1:1"]
"#;

  async fn ask(
    address: SocketAddr,
    who: &str,
    request: &str,
    more: &str,
    body: &str,
  ) -> (u16, String) {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let length = body.len();
    let text = format!(
      "{request} HTTP/1.1\r\nhost: a.test\r\nx-api-key: key-of-{who}\r\nconnection: close\r\n\
       {more}content-length: {length}\r\n\r\n{body}"
    );
    stream.write_all(text.as_bytes()).await.expect("a request");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.expect("an answer");
    let status = answer.split(' ').nth(1).and_then(|one| one.parse().ok());
    let (_, body) = answer.split_once("\r\n\r\n").expect("a body");
    (status.expect("a status"), body.to_owned())
  }

  #[tokio::test]
  async fn everybody_does_what_their_role_allows_and_it_is_written_down() {
    let name = format!("limentin-{}-roles", std::process::id());
    let folder = Folder(std::env::temp_dir().join(name));
    fs::create_dir_all(&folder.0).expect("a folder");
    fs::write(folder.0.join("keys"), KEYS).expect("a file");
    let text = CONFIG.replace("FOLDER", &folder.0.display().to_string());
    let file = folder.0.join("gateway.toml");
    fs::write(&file, &text).expect("a file");
    let admin = Admin::start(file, "g").await.expect("a gateway");
    let socket = folder.0.join("api");
    let _api = open(Arc::clone(&admin), &socket).await.expect("an API");
    let at = admin.gateway().addresses().await[0];

    // Without a name, and with one that has no role.
    assert_eq!(ask(at, "vera", "GET /open", "", "").await.0, 401);
    assert_eq!(ask(at, "nora", "GET /status", "", "").await.0, 403);

    let drain = r#"{"state":"drain"}"#;
    let server = "PATCH /pools/web/servers/127.0.0.1:1";
    let newer = format!("{text}# newer\n");
    for (who, status, change, config, handover) in [
      ("vera", 200, 403, 403, 403),
      ("omar", 200, 200, 403, 403),
      ("adam", 200, 200, 200, 403),
    ] {
      assert_eq!(ask(at, who, "GET /status", "", "").await.0, status, "{who}");
      let (got, body) = ask(at, who, server, "", drain).await;
      assert_eq!(got, change, "{who}: {body}");
      let (got, body) = ask(at, who, "PUT /config", "", &newer).await;
      assert_eq!(got, config, "{who}: {body}");
      let (got, body) = ask(at, who, "POST /handover", "", "").await;
      assert_eq!(got, handover, "{who}: {body}");
    }
    // Whoever may only look can also try a change, and nothing else with that word.
    let spare = r#"{"servers":["127.0.0.1:2"]}"#;
    for (request, status) in [
      ("PUT /config/pools/spare?try", 200),
      ("PUT /config/pools/spare", 403),
      ("DELETE /config/pools/web?try", 200),
      ("DELETE /config/pools/none?try", 422),
      ("POST /config/reload?try", 403),
      ("POST /config/save?try", 403),
      ("PUT /config?try", 403),
    ] {
      let (got, body) = ask(at, "vera", request, "", spare).await;
      assert_eq!(got, status, "{request}: {body}");
    }
    let history = call(&socket, Method::GET, "/history", String::new()).await;
    let history = history.expect("a history");
    assert!(history.contains("\"adam\""), "{history}");
    assert!(history.contains("omar: 127.0.0.1:1 in web"), "{history}");

    // The cookie of somebody who is signed in must not work for other pages.
    let page = "sec-fetch-site: cross-site\r\n";
    assert_eq!(ask(at, "adam", server, page, drain).await.0, 403);
    assert_eq!(ask(at, "adam", "GET /status", page, "").await.0, 200);
    let older = "origin: https://evil.test\r\n";
    assert_eq!(ask(at, "adam", server, older, drain).await.0, 403);
    let own = "sec-fetch-site: same-origin\r\n";
    assert_eq!(ask(at, "adam", server, own, drain).await.0, 200);

    // What is in the config counts at once.
    let less = newer.replace("role = \"operator\"", "role = \"viewer\"");
    let done = call(&socket, Method::PUT, "/config", less).await;
    done.expect("a change");
    assert_eq!(ask(at, "omar", server, "", drain).await.0, 403);

    let changes = call(&socket, Method::GET, "/changes", String::new()).await;
    let changes: Vec<Value> = serde_json::from_str(&changes.expect("changes")).expect("JSON");
    let log = fs::read_to_string(folder.0.join("changes")).expect("a file");
    let lines: Vec<Value> = log
      .lines()
      .map(|line| serde_json::from_str(line).expect("JSON"))
      .collect();
    assert!(lines.iter().rev().eq(&changes), "{lines:?}");
    let told = |change: &Value| {
      let text = |name: &str| change[name].as_str().unwrap_or_default().to_owned();
      (
        text("who"),
        text("from"),
        text("did"),
        change["refused"].is_null(),
      )
    };
    let expect = |who: &str, from: &str, did: &str, done: bool| {
      (who.to_owned(), from.to_owned(), did.to_owned(), done)
    };
    let told: Vec<_> = changes.iter().map(told).collect();
    assert_eq!(told[0], expect("omar", "127.0.0.1", server, false));
    assert_eq!(told[1], expect("the API", "socket", "PUT /config", true));
    assert_eq!(told[2], expect("adam", "127.0.0.1", server, true));
    assert!(told.contains(&expect("vera", "127.0.0.1", "PUT /config", false)));
    assert!(told.iter().all(|(_, _, did, _)| !did.starts_with("GET")));
    admin.stop().await;
  }
}
