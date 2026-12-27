//! Which server a request or a connection gets, and which connections to servers stay open.
#![cfg(test)]

mod tests {
  use std::collections::HashSet;
  use std::net::SocketAddr;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::{sleep, timeout};

  /// Only the long way reads a list here, as in `lane.rs`.
  const WAYS: [&str; 2] = ["close", "x-nothing, close"];

  struct Server {
    address: SocketAddr,
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
  }

  /// Answers each request with its name, and keeps the connection open.
  async fn server(name: usize) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    let (connections, requests) = (Arc::default(), Arc::default());
    let server = Server {
      address,
      connections: Arc::clone(&connections),
      requests: Arc::clone(&requests),
    };
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        connections.fetch_add(1, Ordering::SeqCst);
        let requests = Arc::clone(&requests);
        tokio::spawn(async move {
          let (mut text, mut buffer) = (String::new(), [0; 4096]);
          loop {
            while !text.contains("\r\n\r\n") {
              match stream.read(&mut buffer).await {
                Ok(count @ 1..) => text.push_str(&String::from_utf8_lossy(&buffer[..count])),
                _ => return,
              }
            }
            text.clear();
            requests.fetch_add(1, Ordering::SeqCst);
            let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{name}");
            if stream.write_all(answer.as_bytes()).await.is_err() {
              return;
            }
          }
        });
      }
    });
    server
  }

  async fn servers() -> Vec<Server> {
    let mut servers = Vec::new();
    for name in 0..4 {
      servers.push(server(name).await);
    }
    servers
  }

  fn list(servers: &[Server]) -> String {
    let servers = servers.iter().map(|one| format!("\"{}\"", one.address));
    format!("servers = [{}]", servers.collect::<Vec<_>>().join(", "))
  }

  async fn start(text: &str) -> (Arc<Gateway>, SocketAddr) {
    let config = Config::parse(text).expect("a config");
    let gateway = Gateway::start(config).await.expect("a gateway");
    let address = gateway.addresses().await[0];
    (gateway, address)
  }

  async fn site(pool: &str, rules: &str) -> (Arc<Gateway>, SocketAddr) {
    let text = format!(
      "[[virtual_servers]]\nname = \"web\"\nlisten = \"127.0.0.1:0\"\n\
       routes = [{{ path = \"/\", pool = \"p\", rules = [{rules}] }}]\n{pool}"
    );
    start(&text).await
  }

  /// The last letter of the answer, which is the name of the server.
  async fn ask(address: SocketAddr, path: &str, host: &str, more: &str, way: &str) -> char {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let text = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{more}Connection: {way}\r\n\r\n");
    stream.write_all(text.as_bytes()).await.expect("a write");
    let mut all = String::new();
    let read = timeout(Duration::from_secs(5), stream.read_to_string(&mut all));
    read.await.expect("in time").expect("an answer");
    assert!(all.starts_with("HTTP/1.1 200"), "{all}");
    all.pop().expect("a name")
  }

  #[tokio::test]
  async fn a_hash_of_several_values_leads_to_the_same_server_on_both_ways() {
    let servers = servers().await;
    let pool = format!(
      "[[pools]]\nname = \"p\"\nbalance = \"hash\"\nhash = \"${{host}} ${{query.id}}\"\n{}",
      list(&servers)
    );
    let (_gateway, address) = site(&pool, "").await;
    let mut seen = HashSet::new();
    for host in ["a.test", "b.test"] {
      for id in 0..8 {
        let first = ask(address, &format!("/?id={id}"), host, "", WAYS[0]).await;
        seen.insert(first);
        for way in WAYS {
          // What isn't in the hash makes no difference.
          let path = format!("/other?x=1&id={id}");
          assert_eq!(ask(address, &path, host, "X-A: b\r\n", way).await, first);
        }
      }
    }
    assert!(seen.len() > 2, "{seen:?}");
  }

  #[tokio::test]
  async fn without_a_value_no_server_gets_everything() {
    let servers = servers().await;
    let pool = format!(
      "[[pools]]\nname = \"p\"\nbalance = \"hash\"\nhash = \"${{header.x-user}}\"\n{}",
      list(&servers)
    );
    let (_gateway, address) = site(&pool, "").await;
    for way in WAYS {
      let (mut without, mut with) = (HashSet::new(), HashSet::new());
      for _ in 0..40 {
        without.insert(ask(address, "/", "a", "", way).await);
        with.insert(ask(address, "/", "a", "X-User: me\r\n", way).await);
      }
      assert!(without.len() > 1, "{without:?}");
      assert_eq!(with.len(), 1, "{with:?}");
    }
  }

  #[tokio::test]
  async fn a_copy_has_the_hash_of_its_own_pool() {
    let (servers, copies) = (servers().await, servers().await);
    let pools = format!(
      "[[pools]]\nname = \"p\"\n{}\n[[pools]]\nname = \"copies\"\nbalance = \"hash\"\n\
       hash = \"${{host}}\"\n{}",
      list(&servers),
      list(&copies)
    );
    let (_gateway, address) = site(&pools, "{ copy_to = \"copies\" }").await;
    let count = || copies.iter().map(|one| one.requests.load(Ordering::SeqCst));
    for path in 0..12 {
      ask(address, &format!("/{path}"), "a.test", "", "close").await;
    }
    for _ in 0..100 {
      if count().sum::<usize>() == 12 {
        break;
      }
      sleep(Duration::from_millis(20)).await;
    }
    let mut counts: Vec<usize> = count().collect();
    counts.sort_unstable();
    assert_eq!(counts, [0, 0, 0, 12]);
  }

  #[tokio::test]
  async fn a_stream_has_a_hash_too() {
    let servers = servers().await;
    let text = format!(
      "[[streams]]\nname = \"s\"\nlisten = \"127.0.0.1:0\"\npool = \"p\"\n\
       [[pools]]\nname = \"p\"\nbalance = \"hash\"\nhash = \"${{client}} ${{port}}\"\n{}",
      list(&servers)
    );
    let (_gateway, address) = start(&text).await;
    for _ in 0..12 {
      let mut stream = TcpStream::connect(address).await.expect("a connection");
      let request = b"GET / HTTP/1.1\r\n\r\n";
      stream.write_all(request).await.expect("a write");
      let read = timeout(Duration::from_secs(5), stream.read_u8());
      read.await.expect("in time").expect("an answer");
    }
    let connections = |one: &Server| one.connections.load(Ordering::SeqCst);
    let mut counts: Vec<usize> = servers.iter().map(connections).collect();
    counts.sort_unstable();
    assert_eq!(counts, [0, 0, 0, 12]);
  }

  #[tokio::test]
  async fn a_pool_says_which_connections_stay_open() {
    for (keep, pause, connections) in [
      ("{}", 0, 1),
      ("{ connections = 0 }", 0, 3),
      ("{ idle_seconds = 1 }", 1200, 3),
    ] {
      for way in WAYS {
        let server = [server(0).await];
        let pool = format!("[[pools]]\nname = \"p\"\nkeep = {keep}\n{}", list(&server));
        let (_gateway, address) = site(&pool, "").await;
        for _ in 0..3 {
          ask(address, "/", "a", "", way).await;
          sleep(Duration::from_millis(pause)).await;
        }
        let count = server[0].connections.load(Ordering::SeqCst);
        assert_eq!(count, connections, "keep = {keep}, {way}");
      }
    }
  }
}
