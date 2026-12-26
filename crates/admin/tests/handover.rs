//! A process that takes over from another one while clients are there.
#![cfg(test)]

mod tests {
  use std::fs;
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::time::Duration;

  use http::Method;
  use limentin_admin::{Admin, call, open, open_after};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream, UdpSocket};
  use tokio::time::{sleep, timeout};

  const SOON: Duration = Duration::from_secs(10);

  struct Folder(PathBuf);

  impl Drop for Folder {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  fn folder(name: &str) -> Folder {
    let folder = std::env::temp_dir().join(format!("limentin-{}-{name}", std::process::id()));
    fs::create_dir_all(&folder).expect("a folder");
    fs::write(folder.join("secret"), "0123456789abcdef0123456789abcdef").expect("a file");
    Folder(folder)
  }

  /// Answers with its name, and `/slow` only after a while.
  async fn backend(name: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
          let mut bytes = [0; 4096];
          while let Ok(count) = stream.read(&mut bytes).await
            && count > 0
          {
            if bytes.starts_with(b"GET /slow") {
              sleep(Duration::from_secs(1)).await;
            }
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

  async fn get(address: SocketAddr, path: &str, client: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(address).await?;
    let request = format!(
      "GET {path} HTTP/1.1\r\nhost: a.test\r\nx-client: {client}\r\nconnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await?;
    if !answer.starts_with("HTTP/1.1 200") {
      return Err(std::io::Error::other(answer));
    }
    Ok(answer.rsplit("\r\n").next().unwrap_or_default().to_owned())
  }

  async fn config(folder: &Folder, cluster: &str) -> String {
    let (one, two) = (backend("one").await, backend("two").await);
    let folder = folder.0.display();
    format!(
      r#"
{cluster}

[admin]
socket = "{folder}/api"

[metrics]
listen = "127.0.0.1:0"

[[virtual_servers]]
name = "shop"
listen = "127.0.0.1:0"
routes = [{{ path = "/", pool = "web" }}]

[[streams]]
name = "names"
protocol = "udp"
listen = "127.0.0.1:0"
rules = [{{ answer = {{ text = "me" }} }}]

[[pools]]
name = "web"
servers = ["{one}", "{two}"]
sticky = {{ by = "header:x-client", seconds = 60 }}
"#
    )
  }

  #[tokio::test]
  async fn nobody_notices_that_another_process_takes_over() {
    let port = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let own = port.local_addr().expect("an address");
    drop(port);
    let cluster = r#"
[cluster]
secret_file = "FOLDER/secret"
silence_seconds = 1
members = [{ name = "a", address = "OWN" }, { name = "b", address = "127.0.0.1:9" }]
"#;
    for (name, cluster) in [("alone", ""), ("handover", cluster)] {
      let folder = folder(name);
      let cluster = cluster
        .replace("FOLDER", &folder.0.display().to_string())
        .replace("OWN", &own.to_string());
      let text = config(&folder, &cluster).await;
      let file = folder.0.join("a.toml");
      let socket = folder.0.join("api");
      fs::write(&file, &text).expect("a file");
      let old = Admin::start(file.clone(), "a").await.expect("a gateway");
      let api = open(Arc::clone(&old), &socket).await.expect("an API");
      // The new process must go on with this one, not with the file.
      let newer = format!("{text}\n[[pools]]\nname = \"more\"\nservers = [\"127.0.0.1:1\"]");
      let done = call(&socket, Method::PUT, "/config", newer.clone()).await;
      done.expect("a change");
      let address = old.gateway().addresses().await[0];
      let udp = old.gateway().udp_addresses().await[0];
      let metrics = old.gateway().metrics_address().await;
      let mut servers = Vec::new();
      for client in ["ann", "bob", "cid"] {
        servers.push((client, get(address, "/", client).await.expect("an answer")));
      }

      let slow = tokio::spawn(async move { get(address, "/slow", "ann").await });
      let is_done = Arc::new(AtomicBool::new(false));
      let answers = Arc::new(AtomicUsize::new(0));
      let mut clients = Vec::new();
      for _ in 0..4 {
        let (is_done, answers) = (Arc::clone(&is_done), Arc::clone(&answers));
        clients.push(tokio::spawn(async move {
          while !is_done.load(Ordering::Relaxed) {
            get(address, "/", "dan").await?;
            answers.fetch_add(1, Ordering::Relaxed);
          }
          Ok::<_, std::io::Error>(())
        }));
      }
      sleep(Duration::from_millis(100)).await;

      let new = Admin::take_over(file, "a").await.expect("a new process");
      let new_api = open_after(Arc::clone(&new), &socket).await;
      let _new_api = new_api.expect("an API");
      let id = timeout(SOON, old.succeeded()).await.expect("a successor");
      assert_eq!(id, std::process::id());
      api.leave();
      old.stop().await;
      drop(old);
      let answer = slow.await.expect("a client").expect("the slow answer");
      assert!(["one", "two"].contains(&answer.as_str()), "{answer}");
      let before = answers.load(Ordering::Relaxed);
      sleep(Duration::from_millis(100)).await;
      is_done.store(true, Ordering::Relaxed);
      for client in clients {
        let all = client.await.expect("a client");
        all.expect("every single request is answered");
      }
      assert!(
        answers.load(Ordering::Relaxed) > before,
        "the new one answers"
      );

      assert_eq!(new.gateway().addresses().await, [address]);
      assert_eq!(new.gateway().udp_addresses().await, [udp]);
      assert_eq!(new.gateway().metrics_address().await, metrics);
      for (client, server) in servers {
        assert_eq!(get(address, "/", client).await.expect("an answer"), server);
      }
      let client = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
      client.send_to(b"who?", udp).await.expect("a question");
      let mut bytes = [0; 10];
      let came = timeout(SOON, client.recv(&mut bytes)).await;
      assert_eq!(came.expect("in time").expect("an answer"), 2);
      let now = call(&socket, Method::GET, "/config", String::new()).await;
      assert_eq!(now.expect("the config"), newer);
      let history = call(&socket, Method::GET, "/history", String::new()).await;
      assert!(history.expect("a history").contains("the API"));
      if !cluster.is_empty() {
        for _ in 0..100 {
          if TcpStream::connect(own).await.is_ok() {
            break;
          }
          sleep(Duration::from_millis(50)).await;
        }
        TcpStream::connect(own)
          .await
          .expect("it is among the others");
      }
      new.stop().await;
      assert!(TcpStream::connect(address).await.is_err());
    }
  }

  #[tokio::test]
  async fn a_new_process_that_fails_changes_nothing() {
    let folder = folder("handover-fails");
    let text = config(&folder, "").await;
    let (file, socket) = (folder.0.join("a.toml"), folder.0.join("api"));
    fs::write(&file, &text).expect("a file");
    let refused = Admin::take_over(file.clone(), "a").await.err();
    let refused = refused.expect("nobody is there");
    assert!(refused.contains("api"), "{refused}");
    let old = Admin::start(file, "a").await.expect("a gateway");
    let _api = open(Arc::clone(&old), &socket).await.expect("an API");
    let address = old.gateway().addresses().await[0];
    let place = call(&socket, Method::POST, "/handover", String::new()).await;
    let place = place.expect("a place");
    // It takes everything, and then it is gone.
    let given = std::os::unix::net::UnixStream::connect(&place).expect("a connection");
    sleep(Duration::from_millis(200)).await;
    drop(given);
    sleep(Duration::from_millis(200)).await;
    assert!(!PathBuf::from(place).exists());
    get(address, "/", "ann").await.expect("an answer");
    let done = call(&socket, Method::PUT, "/config", format!("{text}\n")).await;
    done.expect("changes go on too");
    assert!(
      timeout(Duration::from_millis(50), old.succeeded())
        .await
        .is_err()
    );
  }
}
