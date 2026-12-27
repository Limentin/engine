//! Several gateways that work together, each with its own config API.
#![cfg(test)]

mod tests {
  use std::fs;
  use std::net::SocketAddr;
  use std::path::{Path, PathBuf};
  use std::sync::Arc;
  use std::time::Duration;

  use http::Method;
  use limentin_admin::{Admin, Opened, call, open};
  use serde_json::Value;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::sleep;

  struct Folder(PathBuf);

  impl Folder {
    fn new(name: &str) -> Self {
      let folder = std::env::temp_dir().join(format!("limentin-{}-{name}", std::process::id()));
      fs::create_dir_all(&folder).expect("a folder");
      fs::write(folder.join("secret"), "0123456789abcdef0123456789abcdef").expect("a file");
      Self(folder)
    }
  }

  impl Drop for Folder {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  /// A backend that answers every request with its name.
  async fn backend(name: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
          let mut bytes = [0; 4096];
          while stream.read(&mut bytes).await.is_ok_and(|count| count > 0) {
            let length = name.len();
            let answer = format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n{name}");
            if stream.write_all(answer.as_bytes()).await.is_err() {
              return;
            }
          }
        });
      }
    });
    address
  }

  /// Ports that were free a moment ago.
  async fn ports() -> [u16; 2] {
    let some = |_| async { TcpListener::bind("127.0.0.1:0").await.expect("a port") };
    let (one, other) = (some(()).await, some(()).await);
    [one, other].map(|one| one.local_addr().expect("an address").port())
  }

  struct Running {
    admin: Arc<Admin>,
    socket: PathBuf,
    _api: Opened,
  }

  impl Running {
    async fn start(folder: &Folder, name: &str) -> Self {
      let file = folder.0.join(format!("{name}.toml"));
      let admin = Admin::start(file, name).await.expect("a gateway");
      let socket = folder.0.join(format!("{name}.api"));
      let api = open(Arc::clone(&admin), &socket).await.expect("an API");
      Self {
        admin,
        socket,
        _api: api,
      }
    }

    async fn ask(&self, method: Method, path: &str, body: &str) -> Result<String, String> {
      call(&self.socket, method, path, body.to_owned()).await
    }

    async fn config(&self) -> String {
      let config = self.ask(Method::GET, "/config", "").await;
      config.expect("a config")
    }

    async fn get(&self, client: &str) -> (String, String) {
      let address = self.admin.gateway().addresses().await;
      let address = address.first().expect("one");
      let mut stream = TcpStream::connect(address).await.expect("a connection");
      let request = format!(
        "GET / HTTP/1.1\r\nhost: a.test\r\nx-client: {client}\r\nconnection: close\r\n\r\n"
      );
      let sent = stream.write_all(request.as_bytes()).await;
      sent.expect("a request");
      let mut answer = String::new();
      stream.read_to_string(&mut answer).await.expect("an answer");
      let status = answer.split(' ').nth(1).expect("a status").to_owned();
      let body = answer.rsplit("\r\n").next().expect("a body").to_owned();
      (status, body)
    }

    async fn see_others(&self, count: usize) {
      for _ in 0..200 {
        let status = self
          .ask(Method::GET, "/status", "")
          .await
          .expect("a status");
        let status: Value = serde_json::from_str(&status).expect("JSON");
        let others = status.pointer("/cluster/others").and_then(Value::as_array);
        let here = others.expect("others").iter();
        let here = here.filter(|one| one.get("is_here") == Some(&Value::Bool(true)));
        if here.count() == count {
          return;
        }
        sleep(Duration::from_millis(20)).await;
      }
      panic!("they don't find each other");
    }
  }

  async fn config(folder: &Folder) -> String {
    let [a, b] = ports().await;
    let (one, two) = (backend("one").await, backend("two").await);
    let folder = folder.0.display();
    format!(
      r#"
[cluster]
secret_file = "{folder}/secret"
silence_seconds = 1
members = [
  {{ name = "a", address = "127.0.0.1:{a}", values = {{ port = "0" }} }},
  {{ name = "b", address = "127.0.0.1:{b}", values = {{ port = "0" }} }},
]

[[limiters]]
name = "few"
by = "${{header.x-client}}"
requests = 1
seconds = 60
burst = 3

[[virtual_servers]]
name = "shop"
listen = "127.0.0.1:${{gateway.port}}"
rules = [{{ limit = "few" }}]
routes = [{{ path = "/", pool = "web" }}]

[[pools]]
name = "web"
servers = ["{one}", "{two}"]
sticky = {{ by = "header:x-client", seconds = 60 }}
"#
    )
  }

  fn write(folder: &Folder, text: &str) {
    for name in ["a.toml", "b.toml"] {
      fs::write(folder.0.join(name), text).expect("a file");
    }
  }

  fn exists(path: &Path) -> bool {
    path.try_exists().expect("a folder")
  }

  #[tokio::test]
  async fn a_client_can_go_to_any_of_them() {
    let folder = Folder::new("cluster-client");
    write(&folder, &config(&folder).await);
    let a = Running::start(&folder, "a").await;
    let b = Running::start(&folder, "b").await;
    a.see_others(1).await;
    b.see_others(1).await;
    for client in ["ann", "bob", "cid"] {
      // Without the news, half of them would end up on the other server.
      let (_, server) = a.get(client).await;
      a.get(client).await;
      sleep(Duration::from_millis(400)).await;
      assert_eq!(b.get(client).await, ("200".to_owned(), server.clone()));
      assert_eq!(b.get(client).await, ("200".to_owned(), server));
      sleep(Duration::from_millis(400)).await;
      // Two on each are four together.
      assert_eq!(a.get(client).await.0, "429", "{client}");
      assert_eq!(b.get(client).await.0, "429", "{client}");
    }
  }

  #[tokio::test]
  async fn a_config_is_for_all_or_for_none() {
    let folder = Folder::new("cluster-config");
    let text = config(&folder).await;
    write(&folder, &text);
    let a = Running::start(&folder, "a").await;
    let b = Running::start(&folder, "b").await;
    a.see_others(1).await;
    b.see_others(1).await;

    let more = format!("{text}\n[[pools]]\nname = \"more\"\nservers = [\"127.0.0.1:1\"]");
    let done = b.ask(Method::PUT, "/config", &more).await;
    assert!(done.expect("a change").contains("\"version\":2"));
    assert_eq!(a.config().await, more);
    let history = a.ask(Method::GET, "/history", "").await.expect("a history");
    assert!(history.contains("the API, on b"), "{history}");

    // b lacks a file that a has: nobody takes this one.
    fs::write(folder.0.join("page-a"), "hello").expect("a file");
    let page = folder.0.join("page-${gateway.name}");
    let rule = format!(
      "rules = [{{ when = \"path == '/page'\", answer = {{ status = 200, file = \"{}\" }} }}, ",
      page.display()
    );
    let bad = more.replace("rules = [", &rule);
    let refused = a.ask(Method::PUT, "/config", &bad).await;
    let refused = refused.expect_err("b can't use it");
    assert!(refused.contains("b can't use it"), "{refused}");
    assert_eq!(a.config().await, more);
    assert_eq!(b.config().await, more);
    fs::write(folder.0.join("page-b"), "hello").expect("a file");
    a.ask(Method::PUT, "/config", &bad).await.expect("a change");
    assert_eq!(b.config().await, bad);

    // Both at once: one after the other, and nothing is lost.
    let change = |running: &Running, port: u16| {
      let socket = running.socket.clone();
      async move {
        let new = format!("{{\"address\":\"127.0.0.1:{port}\"}}");
        call(&socket, Method::POST, "/pools/more/servers", new).await
      }
    };
    let (one, other) = tokio::join!(change(&a, 2), change(&b, 3));
    one.expect("a change");
    other.expect("a change");
    let now = a.config().await;
    assert_eq!(now, b.config().await);
    assert!(now.contains("127.0.0.1:2") && now.contains("127.0.0.1:3"));

    // One is away, starts with an old file, and hears what is in use.
    b.admin.stop().await;
    drop(b);
    a.see_others(0).await;
    let done = a
      .ask(Method::PUT, "/config", &more)
      .await
      .expect("a change");
    assert!(done.contains("b isn't here"), "{done}");
    let b = Running::start(&folder, "b").await;
    b.see_others(1).await;
    for _ in 0..100 {
      if b.config().await == more {
        break;
      }
      sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(b.config().await, more);
    a.ask(Method::POST, "/config/save", "")
      .await
      .expect("saved");
    assert!(exists(&folder.0.join("b.toml")));
    let file = fs::read_to_string(folder.0.join("b.toml"));
    assert_eq!(file.expect("a file"), more);
  }

  /// The states of the first two sites, in the eyes of this gateway.
  async fn sites(running: &Running) -> [String; 2] {
    let status = running.ask(Method::GET, "/status", "").await;
    let status: Value = serde_json::from_str(&status.expect("a status")).expect("JSON");
    [0, 1].map(|place| {
      let state = status.pointer(&format!("/sites/{place}/state"));
      state.and_then(Value::as_str).expect("a state").to_owned()
    })
  }

  async fn become_like(running: &Running, wanted: [&str; 2]) {
    for _ in 0..250 {
      if sites(running).await == wanted {
        return;
      }
      sleep(Duration::from_millis(20)).await;
    }
    panic!("not {wanted:?}, but {:?}", sites(running).await);
  }

  #[tokio::test]
  async fn a_site_is_down_everywhere_when_its_own_gateway_says_so_or_is_gone() {
    let folder = Folder::new("sites");
    let [a, b] = ports().await;
    let [closed, _] = ports().await;
    let (one, two) = (backend("one").await, backend("two").await);
    let config = format!(
      r#"
[cluster]
secret_file = "{}/secret"
silence_seconds = 1
members = [
  {{ name = "a", address = "127.0.0.1:{a}", values = {{ shop = "{one}" }} }},
  {{ name = "b", address = "127.0.0.1:{b}", values = {{ shop = "{two}" }} }},
]
[[virtual_servers]]
name = "web"
listen = "127.0.0.1:0"
routes = [{{ path = "/", pool = "shop" }}]
[[sites]]
name = "paris"
addresses = ["192.0.2.1"]
gateways = ["a"]
pools = ["shop"]
[[sites]]
name = "london"
addresses = ["192.0.2.2"]
gateways = ["b"]
pools = ["shop"]
[[pools]]
name = "shop"
servers = ["${{gateway.shop}}"]
health = {{ path = "/", interval_seconds = 1, rise = 1, fall = 1 }}
"#,
      folder.0.display()
    );
    for name in ["a", "b"] {
      fs::write(folder.0.join(format!("{name}.toml")), &config).expect("a file");
    }
    let a = Running::start(&folder, "a").await;
    let b = Running::start(&folder, "b").await;
    become_like(&a, ["up", "up"]).await;
    become_like(&b, ["up", "up"]).await;

    // The server of a is another one now, and that one isn't there.
    let worse = config.replace(&one.to_string(), &format!("127.0.0.1:{closed}"));
    let done = b.ask(Method::PUT, "/config", &worse).await;
    done.expect("a change");
    become_like(&b, ["down", "up"]).await;
    become_like(&a, ["down", "up"]).await;

    let done = a.ask(Method::PUT, "/config", &config).await;
    done.expect("a change");
    become_like(&b, ["up", "up"]).await;
    a.admin.stop().await;
    drop(a);
    become_like(&b, ["down", "up"]).await;
  }
}
