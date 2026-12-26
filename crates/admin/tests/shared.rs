//! What one gateway learns about somebody counts at the other one too.
#![cfg(test)]

mod tests {
  use std::fs;
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::{Arc, Mutex};
  use std::time::{Duration, SystemTime, UNIX_EPOCH};

  use aws_lc_rs::digest::{SHA256, digest};
  use aws_lc_rs::rand::SystemRandom;
  use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
  use base64::Engine;
  use base64::prelude::BASE64_URL_SAFE_NO_PAD as BASE64;
  use http::Method;
  use limentin_admin::{Admin, Opened, call, open};
  use serde_json::{Value, json};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::sleep;

  /// News need a tenth of a second.
  const TOLD: Duration = Duration::from_millis(400);

  struct Folder(PathBuf);

  impl Drop for Folder {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  /// An identity provider, a model and an application, all in one.
  async fn others(nonce: Arc<Mutex<String>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("a key");
    let key = Arc::new(Ed25519KeyPair::from_pkcs8(key.as_ref()).expect("a key"));
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let (key, nonce) = (Arc::clone(&key), Arc::clone(&nonce));
        tokio::spawn(async move {
          while let Some((head, _)) = read(&mut stream).await {
            let path = head.split(' ').nth(1).unwrap_or_default();
            let nonce = nonce.lock().expect("a lock").clone();
            let answer = answer(&format!("http://{address}"), path, &key, &nonce);
            let length = answer.len();
            let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length:";
            let answer = format!("{head} {length}\r\n\r\n{answer}");
            if stream.write_all(answer.as_bytes()).await.is_err() {
              return;
            }
          }
        });
      }
    });
    address
  }

  fn answer(own: &str, path: &str, key: &Ed25519KeyPair, nonce: &str) -> String {
    let answer = match path {
      "/.well-known/openid-configuration" => json!({
        "issuer": own,
        "authorization_endpoint": format!("{own}/authorize"),
        "token_endpoint": format!("{own}/token"),
        "jwks_uri": format!("{own}/keys"),
      }),
      "/keys" => {
        let x = BASE64.encode(key.public_key().as_ref());
        json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": x }] })
      }
      "/token" => {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let until = now.expect("a time after 1970").as_secs() + 60;
        let claims =
          json!({ "iss": own, "aud": "wiki", "sub": "kim", "exp": until, "nonce": nonce });
        let parts = [json!({ "alg": "Ed25519" }), claims];
        let text = parts.map(|part| BASE64.encode(part.to_string())).join(".");
        let seal = BASE64.encode(key.sign(text.as_bytes()).as_ref());
        json!({ "id_token": format!("{text}.{seal}"), "access_token": "theirs", "expires_in": 60 })
      }
      "/v1/chat/completions" => {
        json!({ "choices": [], "usage": { "prompt_tokens": 90, "completion_tokens": 20 } })
      }
      _ => return "a page".to_owned(),
    };
    answer.to_string()
  }

  /// A head and a body.
  async fn read(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
      head.push(stream.read_u8().await.ok()?);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let length = head.lines().find_map(|line| {
      let (name, value) = line.split_once(": ")?;
      let is_length = name.eq_ignore_ascii_case("content-length");
      is_length.then(|| value.parse::<usize>().ok()).flatten()
    });
    let mut body = vec![0; length.unwrap_or(0)];
    stream.read_exact(&mut body).await.ok()?;
    Some((head, String::from_utf8_lossy(&body).into_owned()))
  }

  struct Running {
    admin: Arc<Admin>,
    socket: PathBuf,
    address: SocketAddr,
    _api: Opened,
  }

  impl Running {
    async fn start(folder: &Folder, name: &str) -> Self {
      let file = folder.0.join(format!("{name}.toml"));
      let admin = Admin::start(file, name).await.expect("a gateway");
      let socket = folder.0.join(format!("{name}.api"));
      let api = open(Arc::clone(&admin), &socket).await.expect("an API");
      let address = admin.gateway().addresses().await[0];
      Self {
        admin,
        socket,
        address,
        _api: api,
      }
    }

    async fn api(&self, method: Method, path: &str, body: &str) -> String {
      let answer = call(&self.socket, method, path, body.to_owned()).await;
      answer.expect("an answer")
    }

    /// The status, and the head of the answer.
    async fn ask(&self, line: &str, headers: &str, body: &str) -> (String, String) {
      let mut stream = TcpStream::connect(self.address)
        .await
        .expect("a connection");
      let length = body.len();
      let request = format!(
        "{line} HTTP/1.1\r\nhost: a.test\r\naccept: text/html\r\n{headers}\
         content-length: {length}\r\n\r\n{body}"
      );
      let sent = stream.write_all(request.as_bytes()).await;
      sent.expect("a request");
      let (head, _) = read(&mut stream).await.expect("an answer");
      let status = head.split(' ').nth(1).expect("a status").to_owned();
      (status, head)
    }
  }

  const CONFIG: &str = r#"
[cluster]
secret_file = "FOLDER/secret"
members = [
  { name = "a", address = "127.0.0.1:PORT-A" },
  { name = "b", address = "127.0.0.1:PORT-B" },
]

[[virtual_servers]]
name = "web"
listen = "127.0.0.1:0"
rules = [
  { when = "path starts_with '/partners'", api_key = "partners" },
  { when = "path starts_with '/wiki'", sign_in = "staff" },
]
routes = [{ path = "/v1", ai = "models" }, { path = "/", pool = "others" }]

[[pools]]
name = "others"
servers = ["OTHERS"]

[[api_keys]]
name = "partners"
file = "FOLDER/keys"
plans.small = { requests = 2, per = "month" }

[[sign_ins]]
name = "staff"
issuer = "http://OTHERS"
client_id = "wiki"
path = "/wiki/in"

[[ai_providers]]
name = "own"
pool = "others"

[[ai]]
name = "models"
[[ai.models]]
name = "chat"
to = [{ provider = "own" }]
[[ai.budgets]]
name = "each"
by = "${header.x-user}"
tokens = 100
per = "month"

[[tables]]
name = "moved"
by = "${path}"
entries = {}
"#;

  /// Two gateways that know each other.
  async fn two(folder: &Folder, others: SocketAddr) -> [Running; 2] {
    let free = [(); 2].map(|()| std::net::TcpListener::bind("127.0.0.1:0").expect("a port"));
    let [a, b] = free.map(|one| one.local_addr().expect("an address").port());
    let key = digest(&SHA256, b"abc");
    let key: String = key.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let config = CONFIG
      .replace("FOLDER", &folder.0.display().to_string())
      .replace("OTHERS", &others.to_string())
      .replace("PORT-A", &a.to_string())
      .replace("PORT-B", &b.to_string());
    fs::create_dir_all(&folder.0).expect("a folder");
    for (name, text) in [
      ("secret", "0123456789abcdef0123456789abcdef"),
      ("keys", &format!("shop:{key}:small\n")),
      ("a.toml", &config),
      ("b.toml", &config),
    ] {
      fs::write(folder.0.join(name), text).expect("a file");
    }
    let both = [
      Running::start(folder, "a").await,
      Running::start(folder, "b").await,
    ];
    for one in &both {
      for _ in 0..200 {
        let status: Value =
          serde_json::from_str(&one.api(Method::GET, "/status", "").await).expect("JSON");
        if status.pointer("/cluster/others/0/is_here") == Some(&Value::Bool(true)) {
          break;
        }
        sleep(Duration::from_millis(20)).await;
      }
    }
    both
  }

  fn value(address: &str, name: &str) -> String {
    let start = format!("{name}=");
    let mut pairs = address.split(['?', '&', '\r']);
    let found = pairs.find_map(|pair| pair.strip_prefix(&start));
    found.expect(name).to_owned()
  }

  fn cookies(heads: &[&str]) -> String {
    let lines = heads.iter().flat_map(|head| head.lines());
    let all = lines.filter_map(|line| line.strip_prefix("set-cookie: "));
    let all = all.filter_map(|cookie| cookie.split(';').next());
    let all: Vec<_> = all.filter(|cookie| !cookie.ends_with('=')).collect();
    format!("cookie: {}\r\n", all.join("; "))
  }

  #[tokio::test]
  async fn quotas_budgets_tables_and_sign_ins_are_the_same_everywhere() {
    let name = format!("limentin-{}-shared", std::process::id());
    let folder = Folder(std::env::temp_dir().join(name));
    let nonce = Arc::new(Mutex::new(String::new()));
    let [a, b] = two(&folder, others(Arc::clone(&nonce)).await).await;

    let key = "x-api-key: abc\r\n";
    assert_eq!(a.ask("GET /partners", key, "").await.0, "200");
    assert_eq!(b.ask("GET /partners", key, "").await.0, "200");
    let chat = r#"{"model":"chat","messages":[{"role":"user","content":"Hi"}]}"#;
    let ask = "POST /v1/chat/completions";
    assert_eq!(a.ask(ask, "x-user: ann\r\n", chat).await.0, "200");
    let change = r#"{"/old":"/new"}"#;
    a.api(Method::PATCH, "/tables/moved", change).await;
    sleep(TOLD).await;
    assert_eq!(a.ask("GET /partners", key, "").await.0, "429");
    assert_eq!(b.ask("GET /partners", key, "").await.0, "429");
    assert_eq!(b.ask(ask, "x-user: ann\r\n", chat).await.0, "429");
    assert_eq!(b.ask(ask, "x-user: bob\r\n", chat).await.0, "200");
    let table = b.api(Method::GET, "/tables/moved", "").await;
    assert!(table.contains("/new"), "{table}");

    // The way to the provider begins at a and ends at b.
    let (status, first) = a.ask("GET /wiki", "", "").await;
    assert_eq!(status, "303", "{first}");
    *nonce.lock().expect("a lock") = value(&first, "nonce");
    let back = format!("GET /wiki/in/done?code=c1&state={}", value(&first, "state"));
    let (status, second) = b.ask(&back, &cookies(&[&first]), "").await;
    assert_eq!(status, "303", "{second}");
    let browser = cookies(&[&second]);
    sleep(TOLD).await;
    assert_eq!(a.ask("GET /wiki", &browser, "").await.0, "200");
    assert_eq!(b.ask("GET /wiki", &browser, "").await.0, "200");
    let who = r#"{"user":"kim"}"#;
    a.api(Method::POST, "/sign-ins/staff/sign-out", who).await;
    sleep(TOLD).await;
    assert_eq!(b.ask("GET /wiki", &browser, "").await.0, "303");
    a.admin.stop().await;
    b.admin.stop().await;
  }
}
