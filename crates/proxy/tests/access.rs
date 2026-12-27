//! Who may come in, through a whole gateway, with an identity provider on this computer.
#![cfg(test)]

mod tests {
  use std::collections::HashMap;
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::{Duration, SystemTime, UNIX_EPOCH};

  use aws_lc_rs::digest::{SHA256, digest};
  use aws_lc_rs::hmac;
  use aws_lc_rs::rand::SystemRandom;
  use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
  use base64::Engine;
  use base64::prelude::BASE64_URL_SAFE_NO_PAD as BASE64;
  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use serde_json::{Value, json};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::timeout;

  const SOON: Duration = Duration::from_secs(20);
  const SECRET: &str = "a secret that is long enough for HS256";
  const PAGE: &str = "Accept: text/html\r\n";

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

  /// Says what it got, with headers that a rule may have to replace.
  async fn backend() -> SocketAddr {
    let headers = "Access-Control-Allow-Origin: *\r\nReferrer-Policy: origin\r\n\
                   Cache-Control: max-age=60\r\n";
    serve(move |head, _| (headers.to_owned(), head.to_owned())).await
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

    /// A header as the backend got it.
    fn sent(&self, name: &str) -> Option<&str> {
      let mut lines = self.text.lines().filter_map(|line| line.split_once(": "));
      lines
        .find(|(one, _)| one.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
    }
  }

  async fn ask(address: SocketAddr, line: &str, headers: &str) -> Got {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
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
      text: String::from_utf8_lossy(&body).into_owned(),
    }
  }

  fn config(backend: SocketAddr, rules: &str, more: &str) -> Config {
    let text = format!(
      r#"
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      rules = [{rules}]
      routes = [{{ path = "/", pool = "app" }}]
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
      let name = format!("limentin-access-{}-{number}", std::process::id());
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

  fn seconds() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.expect("a time after 1970").as_secs()
  }

  fn unsigned(head: &Value, claims: &Value) -> String {
    let encode = |value: &Value| BASE64.encode(value.to_string());
    format!("{}.{}", encode(head), encode(claims))
  }

  fn with_secret(claims: &Value) -> String {
    let text = unsigned(&json!({"alg": "HS256"}), claims);
    let key = hmac::Key::new(hmac::HMAC_SHA256, SECRET.as_bytes());
    let seal = hmac::sign(&key, text.as_bytes());
    format!("{text}.{}", BASE64.encode(seal.as_ref()))
  }

  struct Signer(Ed25519KeyPair);

  impl Signer {
    fn new() -> Self {
      let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("a key");
      Self(Ed25519KeyPair::from_pkcs8(key.as_ref()).expect("a key"))
    }

    fn jwk(&self) -> Value {
      let x = BASE64.encode(self.0.public_key().as_ref());
      json!({"kty": "OKP", "crv": "Ed25519", "x": x})
    }

    fn sign(&self, head: &Value, claims: &Value) -> String {
      let text = unsigned(head, claims);
      let signature = self.0.sign(text.as_bytes());
      format!("{text}.{}", BASE64.encode(signature.as_ref()))
    }
  }

  const TOKENS: &str = r#"
    [[tokens]]
    name = "api"
    issuer = "https://id.test"
    audience = "shop"
    secret_file = "FILE"
  "#;

  fn claims() -> Value {
    json!({"iss": "https://id.test", "aud": "shop", "sub": "kim", "exp": seconds() + 60})
  }

  #[tokio::test]
  async fn only_a_good_token_gets_in() {
    let secret = File::new(SECRET);
    let rules = r#"{ token = "api", headers = { set = { x-user = "${user}" } } },
      { when = "path starts_with '/admin' and token.role != 'admin'",
        answer = { status = 403, text = "no" } }"#;
    let more = TOKENS.replace("FILE", &secret.name());
    let (_gateway, web) = start(config(backend().await, rules, &more)).await;
    let bearer = |token: &str| format!("Authorization: Bearer {token}\r\n");
    let good = with_secret(&claims());
    let got = ask(web, "GET /", &bearer(&good)).await;
    assert_eq!(
      (got.status.as_str(), got.sent("x-user")),
      ("200", Some("kim"))
    );
    assert_eq!(ask(web, "GET /admin", &bearer(&good)).await.status, "403");
    let got = ask(web, "GET /", "").await;
    assert_eq!(got.status, "401");
    assert_eq!(got.header("www-authenticate"), "Bearer");
    let mut old = claims();
    old["exp"] = json!(seconds() - 120);
    let mut other = claims();
    other["aud"] = json!("bank");
    let mut role = claims();
    role["role"] = json!("admin");
    let role = with_secret(&role);
    assert_eq!(ask(web, "GET /admin", &bearer(&role)).await.status, "200");
    // The signature of one token under the claims of another.
    let (claims_of_role, _) = role.rsplit_once('.').expect("a signature");
    let (_, seal) = good.rsplit_once('.').expect("a signature");
    let none = unsigned(&json!({"alg": "none"}), &claims());
    for token in [
      with_secret(&old),
      with_secret(&other),
      format!("{claims_of_role}.{seal}"),
      format!("{none}."),
      "x".to_owned(),
    ] {
      let got = ask(web, "GET /", &bearer(&token)).await;
      assert_eq!(got.status, "401", "{token}");
      let way = got.header("www-authenticate");
      assert!(way.starts_with("Bearer error=\"invalid_token\""), "{way}");
    }
    let twice = format!("{}{}", bearer(&good), bearer(&good));
    assert_eq!(ask(web, "GET /", &twice).await.status, "401");
  }

  #[tokio::test]
  async fn a_stolen_token_needs_the_key_too() {
    let secret = File::new(SECRET);
    let more = TOKENS.replace("FILE", &secret.name());
    let (_gateway, web) = start(config(backend().await, r#"{ token = "api" }"#, &more)).await;
    let owner = Signer::new();
    let x = owner.jwk()["x"].as_str().expect("a key").to_owned();
    let print = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    let hash = |text: &str| BASE64.encode(digest(&SHA256, text.as_bytes()).as_ref());
    let mut bound = claims();
    bound["cnf"] = json!({ "jkt": hash(&print) });
    let token = with_secret(&bound);
    let proof = |signer: &Signer, id: &str, address: &str| {
      let head = json!({"typ": "dpop+jwt", "alg": "Ed25519", "jwk": signer.jwk()});
      let claims = json!({
        "jti": id, "htm": "GET", "htu": address, "iat": seconds(), "ath": hash(&token),
      });
      let proof = signer.sign(&head, &claims);
      format!("Authorization: DPoP {token}\r\nDPoP: {proof}\r\n")
    };
    let first = proof(&owner, "1", "http://a.test/x");
    assert_eq!(ask(web, "GET /x?a=1", &first).await.status, "200");
    let bare = format!("Authorization: Bearer {token}\r\n");
    for (why, headers) in [
      ("used before", first),
      ("another place", proof(&owner, "2", "http://a.test/y")),
      (
        "the key of a thief",
        proof(&Signer::new(), "3", "http://a.test/x"),
      ),
      ("no proof", bare),
    ] {
      assert_eq!(ask(web, "GET /x", &headers).await.status, "401", "{why}");
    }
  }

  /// An identity provider. The test says what is in its next token.
  async fn provider(say: Arc<Mutex<Value>>) -> SocketAddr {
    let signer = Signer::new();
    serve(move |head, body| {
      let path = head.split(' ').nth(1).unwrap_or_default();
      let host = head.lines().find_map(|line| line.strip_prefix("host: "));
      let own = format!("http://{}", host.unwrap_or_default());
      let answer = match path {
        "/.well-known/openid-configuration" => json!({
          "issuer": own,
          "authorization_endpoint": format!("{own}/authorize"),
          "token_endpoint": format!("{own}/token"),
          "jwks_uri": format!("{own}/keys"),
          "end_session_endpoint": format!("{own}/out"),
        }),
        "/keys" => json!({ "keys": [signer.jwk()] }),
        "/token" if body.contains("grant_type=client_credentials") => {
          json!({"access_token": "for-the-backend", "expires_in": 3600})
        }
        _ => {
          assert!(body.contains("code=c1"), "{body}");
          let mut claims = json!({"iss": own, "aud": "wiki", "exp": seconds() + 60});
          let said = say.lock().expect("a lock").clone();
          let said = said.as_object().expect("an object").clone();
          claims.as_object_mut().expect("an object").extend(said);
          let token = signer.sign(&json!({"alg": "Ed25519"}), &claims);
          json!({"id_token": token, "access_token": "theirs", "expires_in": 3600})
        }
      };
      (
        "Content-Type: application/json\r\n".to_owned(),
        answer.to_string(),
      )
    })
    .await
  }

  fn value(address: &str, name: &str) -> String {
    let (_, query) = address.split_once('?').expect("a query");
    let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
    let found = pairs.find(|(one, _)| *one == name);
    found.expect(name).1.to_owned()
  }

  /// The cookies that a browser has after these answers.
  fn cookies(answers: &[&Got]) -> String {
    let mut all: HashMap<String, String> = HashMap::new();
    let headers = answers.iter().flat_map(|got| &got.headers);
    for (_, cookie) in headers.filter(|(name, _)| name == "set-cookie") {
      let pair = cookie.split(';').next().expect("a pair");
      let (name, value) = pair.split_once('=').expect("a value");
      all.insert(name.to_owned(), value.to_owned());
    }
    all.retain(|_, value| !value.is_empty());
    let all: Vec<_> = all
      .iter()
      .map(|(name, value)| format!("{name}={value}"))
      .collect();
    format!("Cookie: {}; theme=dark\r\n", all.join("; "))
  }

  #[tokio::test]
  async fn an_application_without_a_sign_in_gets_one() {
    let say = Arc::new(Mutex::new(json!({})));
    let provider = provider(Arc::clone(&say)).await;
    let rules = r#"{ cors = { origins = "https://b.test" } },
      { sign_in = "staff",
        headers = { set = { x-user = "${user}", x-mail = "${identity.email}" } } }"#;
    let more = format!(
      r#"
      [[sign_ins]]
      name = "staff"
      issuer = "http://{provider}"
      client_id = "wiki"
      "#
    );
    let (gateway, web) = start(config(backend().await, rules, &more)).await;
    let first = ask(web, "GET /page?a=1", PAGE).await;
    assert_eq!(first.status, "303");
    let place = first.header("location").to_owned();
    assert!(
      place.starts_with(&format!("http://{provider}/authorize?")),
      "{place}"
    );
    *say.lock().expect("a lock") =
      json!({"sub": "kim", "email": "kim@a.test", "nonce": value(&place, "nonce")});
    let back = format!(
      "GET /.sign-in/done?code=c1&state={}",
      value(&place, "state")
    );
    // Without its cookie, the answer is worth nothing.
    assert_eq!(ask(web, &back, PAGE).await.status, "403");
    let second = ask(web, &back, &cookies(&[&first])).await;
    assert_eq!(second.status, "303", "{}", second.text);
    assert_eq!(second.header("location"), "/page?a=1");
    let browser = cookies(&[&first, &second]);
    // What the client says about itself doesn't count.
    let got = ask(web, "GET /page?a=1", &format!("{browser}X-User: boss\r\n")).await;
    assert_eq!(got.sent("x-user"), Some("kim"));
    assert_eq!(got.sent("x-mail"), Some("kim@a.test"));
    assert_eq!(got.sent("cookie"), Some("theme=dark"));
    assert_eq!(got.sent("authorization"), None);
    // The session stays here, whatever is next to it.
    let other = browser.replace("theme=dark", "theme=dunkelgrün");
    let got = ask(web, "GET /page", &format!("{other}Cookie: more=1\r\n")).await;
    assert_eq!(got.sent("cookie"), Some("theme=dunkelgrün; more=1"));
    // Back in the history of the browser.
    let again = ask(web, &back, &browser).await;
    assert_eq!(
      (again.status.as_str(), again.header("location")),
      ("303", "/")
    );
    // A script gets no page of the provider, and CORS works without a cookie.
    assert_eq!(ask(web, "GET /data", "Accept: */*\r\n").await.status, "401");
    let question = "Origin: https://b.test\r\nAccess-Control-Request-Method: GET\r\n";
    assert_eq!(ask(web, "OPTIONS /data", question).await.status, "204");
    assert_eq!(gateway.status().sign_ins[0].sessions, 1);
    // Another website can't sign them out.
    let evil = format!("{browser}Sec-Fetch-Site: cross-site\r\n");
    assert_eq!(ask(web, "GET /.sign-in/out", &evil).await.status, "403");
    let out = ask(web, "GET /.sign-in/out", &browser).await;
    let place = out.header("location");
    assert!(
      place.starts_with(&format!("http://{provider}/out?")),
      "{place}"
    );
    assert_eq!(ask(web, "GET /page", &browser).await.status, "401");
    assert_eq!(ask(web, "GET /.sign-in/bye", "").await.status, "200");
    assert_eq!(gateway.sign_out("staff", "kim").await, Ok(0));
    assert!(gateway.sign_out("other", "kim").await.is_err());
  }

  #[tokio::test]
  async fn a_provider_that_is_down_lets_nobody_in() {
    let more = r#"
      [[sign_ins]]
      name = "staff"
      issuer = "http://127.0.0.1:1"
      client_id = "wiki"
    "#;
    let rules = r#"{ sign_in = "staff" }"#;
    let (_gateway, web) = start(config(backend().await, rules, more)).await;
    let got = ask(web, "GET /", PAGE).await;
    assert_eq!(got.status, "503");
    // The rest is for the log.
    assert!(!got.text.contains("127.0.0.1"), "{}", got.text);
    let optional = r#"{ sign_in = { in = "staff", optional = true } }"#;
    let (_gateway, web) = start(config(backend().await, optional, more)).await;
    assert_eq!(ask(web, "GET /", PAGE).await.status, "200");
  }

  #[tokio::test]
  async fn keys_have_quotas() {
    let hash = digest(&SHA256, b"abc");
    let hash: String = hash
      .as_ref()
      .iter()
      .map(|byte| format!("{byte:02x}"))
      .collect();
    let keys = File::new(&format!("shop:{hash}:small\n"));
    let usage = File::new("{}");
    let more = format!(
      r#"
      [[api_keys]]
      name = "partners"
      file = "{}"
      usage_file = "{}"
      plans.small = {{ requests = 2, per = "month" }}
      "#,
      keys.name(),
      usage.name()
    );
    let rules = r#"{ api_key = "partners",
      headers = { set = { x-user = "${user}", x-plan = "${api_key.plan}" } } }"#;
    let backend = backend().await;
    let (gateway, web) = start(config(backend, rules, &more)).await;
    assert_eq!(ask(web, "GET /", "").await.status, "401");
    assert_eq!(ask(web, "GET /", "X-API-Key: abd\r\n").await.status, "401");
    let got = ask(web, "GET /", "X-API-Key: abc\r\n").await;
    assert_eq!(
      (got.sent("x-user"), got.sent("x-plan")),
      (Some("shop"), Some("small"))
    );
    assert_eq!(got.sent("x-api-key"), None);
    assert!(got.header("ratelimit").starts_with("\"small\";r=1;t="));
    assert_eq!(got.header("ratelimit-policy"), "\"small\";q=2");
    gateway.stop().await;
    // A restart gives nobody more.
    let (_gateway, web) = start(config(backend, rules, &more)).await;
    assert_eq!(ask(web, "GET /", "X-API-Key: abc\r\n").await.status, "200");
    let got = ask(web, "GET /", "X-API-Key: abc\r\n").await;
    assert_eq!(got.status, "429");
    assert!(got.header("retry-after").parse::<u64>().expect("a number") > 0);
  }

  #[tokio::test]
  async fn a_key_in_the_query_stays_here_however_it_is_written() {
    let hash = digest(&SHA256, b"abc");
    let hash: String = hash
      .as_ref()
      .iter()
      .map(|byte| format!("{byte:02x}"))
      .collect();
    let keys = File::new(&format!("shop:{hash}\n"));
    let more = format!(
      r#"
      [[api_keys]]
      name = "partners"
      file = "{}"
      from = "${{query.key}}"
      "#,
      keys.name()
    );
    let rules = r#"{ api_key = "partners" }"#;
    let (_gateway, web) = start(config(backend().await, rules, &more)).await;
    for name in ["key", "%6bey", "k%65%79"] {
      let got = ask(web, &format!("GET /a?b=1&{name}=abc&c=2"), "").await;
      assert_eq!(got.status, "200", "{name}");
      assert!(got.text.starts_with("GET /a?b=1&c=2 "), "{}", got.text);
    }
  }

  #[tokio::test]
  async fn a_link_is_good_as_it_was_made() {
    let secret = File::new(SECRET);
    let rules = format!(
      r#"{{ signed_link = {{ secret_file = "{}" }} }}"#,
      secret.name()
    );
    let (_gateway, web) = start(config(backend().await, &rules, "")).await;
    let sign = |end: u64| {
      let key = hmac::Key::new(hmac::HMAC_SHA256, SECRET.as_bytes());
      let text = format!("limentin link\n/file\na=1\n{end}\n");
      let seal = BASE64.encode(hmac::sign(&key, text.as_bytes()).as_ref());
      format!("/file?a=1&expires={end}&signature={seal}")
    };
    let link = sign(seconds() + 60);
    let got = ask(web, &format!("GET {link}"), "").await;
    assert_eq!(got.status, "200");
    assert!(
      got.text.starts_with("GET /file?a=1 HTTP/1.1"),
      "{}",
      got.text
    );
    for line in [
      format!("GET {}", link.replace("a=1", "a=2")),
      format!("GET {}", link.replace("/file", "/other")),
      format!("POST {link}"),
      format!("GET {}", sign(seconds() - 1)),
      "GET /file?a=1".to_owned(),
    ] {
      assert_eq!(ask(web, &line, "").await.status, "403", "{line}");
    }
  }

  #[tokio::test]
  async fn browsers_hear_what_others_may_do() {
    let rules = r#"{ cors = { origins = "https://b.test", credentials = true } },
      { csrf = {} }, { security_headers = {} },
      { when = "path == '/no'", answer = { status = 403, text = "no" } }"#;
    let (_gateway, web) = start(config(backend().await, rules, "")).await;
    let friend = "Origin: https://b.test\r\n";
    let got = ask(web, "GET /", friend).await;
    let allowed = "access-control-allow-origin";
    assert_eq!(got.header(allowed), "https://b.test");
    let origins = got.headers.iter().filter(|(name, _)| name == allowed);
    assert_eq!(origins.count(), 1);
    assert_eq!(
      ask(web, "GET /no", friend).await.header(allowed),
      "https://b.test"
    );
    // The backend would let everybody read it.
    let got = ask(web, "GET /", "Origin: https://evil.test\r\n").await;
    assert_eq!((got.header(allowed), got.header("vary")), ("", "Origin"));
    assert_eq!(got.header("x-content-type-options"), "nosniff");
    assert_eq!(got.header("referrer-policy"), "origin");
    assert_eq!(got.header("strict-transport-security"), "");
    let form = "Origin: https://evil.test\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 0\r\n";
    assert_eq!(ask(web, "POST /", form).await.status, "403");
    let own = "Origin: http://a.test\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 0\r\n";
    assert_eq!(ask(web, "POST /", own).await.status, "200");
  }

  #[tokio::test]
  async fn the_backend_gets_a_secret_that_nobody_else_sees() {
    let provider = provider(Arc::default()).await;
    let secret = File::new(SECRET);
    let more = format!(
      r#"
      [[credentials]]
      name = "app"
      token_url = "http://{provider}/token"
      client_id = "gateway"
      client_secret_file = "{}"
      [[caches]]
      name = "main"
      memory_mb = 16
      "#,
      secret.name()
    );
    let rules = r#"{ credentials = "app" },
      { when = "path == '/kept'", cache = "main" },
      { answer_headers = { set = { x-cache = "${cache}" } } }"#;
    let (gateway, web) = start(config(backend().await, rules, &more)).await;
    let mut capture = gateway.capture(None, 1, false);
    let theirs = "Authorization: Basic b3duOm93bg==\r\n";
    let got = ask(web, "GET /", theirs).await;
    assert_eq!(got.sent("authorization"), Some("Bearer for-the-backend"));
    let line = timeout(SOON, capture.recv()).await.expect("in time");
    let line = line.expect("a line");
    assert!(!line.contains("for-the-backend"), "{line}");
    let got = ask(web, "GET /kept", "").await;
    assert_eq!(got.sent("authorization"), Some("Bearer for-the-backend"));
    assert_eq!(got.header("x-cache"), "miss");
    assert_eq!(ask(web, "GET /kept", "").await.header("x-cache"), "hit");
  }
}
