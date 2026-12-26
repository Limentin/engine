//! Two gateways with the same secret, and clients whose packets reach the wrong one.

use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Instant;

use limentin_base::Name;
use limentin_config::Config;
use limentin_proxy::{Before, Elsewhere, Gateway, Moved, Others, Said, Sockets, Waiting};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::tools::*;

/// The way to one other gateway, without any network.
struct Way {
  me: Name,
  other: OnceLock<Weak<Gateway>>,
  is_open: AtomicBool,
  /// The other one is the process before.
  is_older: bool,
}

impl Way {
  fn other(&self) -> Option<Arc<Gateway>> {
    let is_open = self.is_open.load(Ordering::Relaxed);
    self.other.get().filter(|_| is_open)?.upgrade()
  }
}

impl Elsewhere for Way {
  fn pass_on(&self, server: &[u8], moved: Moved<'_>) -> bool {
    let other = self.other().filter(|_| !self.is_older);
    let other = other.filter(|other| other.own_server_id() == server);
    other.is_some_and(|other| {
      other.quic_ports().came(&self.me, moved);
      true
    })
  }

  fn pass_to_older(&self, for_calls: bool, moved: Moved<'_>) -> bool {
    let older = self.other().filter(|_| self.is_older);
    older.is_some_and(|older| {
      older.came_back(for_calls, moved);
      true
    })
  }

  fn send_back(&self, _: &Name, moved: Moved<'_>) {
    if let Some(other) = self.other() {
      other.quic_ports().answer(moved);
    }
  }
}

impl Others for Way {
  fn settle(&self) -> Waiting<'_> {
    Box::pin(async {})
  }

  fn renew<'a>(&'a self, _: &'a Name, _: String) -> Waiting<'a> {
    Box::pin(async {})
  }

  fn tell(&self, _: Said) {}

  fn members(&self) -> Vec<(String, bool)> {
    Vec::new()
  }
}

/// The network in front of both: one address for clients, and it changes its mind.
struct Network {
  address: SocketAddr,
  to_the_second: Arc<AtomicBool>,
}

async fn network(first: SocketAddr, second: SocketAddr) -> Network {
  let front = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
  let address = front.local_addr().expect("an address");
  let ways = [
    UdpSocket::bind("127.0.0.1:0").await.expect("a port"),
    UdpSocket::bind("127.0.0.1:0").await.expect("a port"),
  ];
  let to_the_second = Arc::new(AtomicBool::new(false));
  let choice = Arc::clone(&to_the_second);
  tokio::spawn(async move {
    let mut client = None;
    let (mut a, mut b, mut c) = ([0; 2048], [0; 2048], [0; 2048]);
    loop {
      tokio::select! {
        Ok((length, from)) = front.recv_from(&mut a) => {
          client = Some(from);
          let (way, to) = match choice.load(Ordering::Relaxed) {
            false => (&ways[0], first),
            true => (&ways[1], second),
          };
          way.send_to(&a[..length], to).await.expect("a way");
        }
        Ok((length, _)) = ways[0].recv_from(&mut b) => {
          front.send_to(&b[..length], client.expect("a client")).await.expect("a way");
        }
        Ok((length, _)) = ways[1].recv_from(&mut c) => {
          front.send_to(&c[..length], client.expect("a client")).await.expect("a way");
        }
      }
    }
  });
  Network {
    address,
    to_the_second,
  }
}

async fn two(files: &Files) -> ([Arc<Gateway>; 2], [Arc<Way>; 2], Network) {
  fs::write(files.0.join("secret"), "0123456789abcdef0123456789abcdef").expect("a file");
  let pool = format!("servers = [\"{}\"]", backend().await);
  let mut gateways = Vec::new();
  let mut ways = Vec::new();
  for name in ["one", "two"] {
    let address = "127.0.0.1:0".parse().expect("an address");
    let cluster = r#"
      [cluster]
      secret_file = "DIR/secret"
      members = [{ name = "one", address = "127.0.0.1:1" }, { name = "two", address = "127.0.0.1:2" }]
    "#;
    let cluster = format!("{METRICS}\n{cluster}");
    let text = files.config(address, &pool, &cluster, "", "");
    let config = Config::parse_for(&text, name).expect("a config");
    let gateway = Gateway::start(config).await.expect("a gateway");
    let way = Arc::new(Way {
      me: Name::try_from(name).expect("a name"),
      other: OnceLock::new(),
      is_open: AtomicBool::new(true),
      is_older: false,
    });
    gateway.work_with(Arc::clone(&way) as _);
    gateways.push(gateway);
    ways.push(way);
  }
  let gateways: [Arc<Gateway>; 2] = gateways.try_into().ok().expect("two");
  let ways: [Arc<Way>; 2] = ways.try_into().ok().expect("two");
  let _ = ways[0].other.set(Arc::downgrade(&gateways[1]));
  let _ = ways[1].other.set(Arc::downgrade(&gateways[0]));
  let (first, second) = (gateways[0].addresses().await, gateways[1].addresses().await);
  let network = network(first[0], second[0]).await;
  (gateways, ways, network)
}

#[tokio::test]
async fn a_connection_goes_on_when_its_packets_reach_another_gateway() {
  let files = Files::new("together");
  let ([one, two], _ways, network) = two(&files).await;
  let mut open = files.client().open(network.address).await;
  let open = open.as_mut().expect("a connection");
  open.get("/").await.expect("an answer");
  network.to_the_second.store(true, Ordering::Relaxed);
  check_big(&open.get("/big").await.expect("the whole answer"));
  wait_for(&one, "http3_connections_total 1").await;
  wait_for(&two, "http3_connections_total 0").await;
  // And back again.
  network.to_the_second.store(false, Ordering::Relaxed);
  open.get("/").await.expect("an answer");
  // New clients are at home where they arrive.
  network.to_the_second.store(true, Ordering::Relaxed);
  let other = files.client().open(network.address).await;
  other
    .expect("a connection")
    .get("/")
    .await
    .expect("an answer");
  wait_for(&two, "http3_connections_total 1").await;
}

#[tokio::test]
async fn a_client_hears_at_once_that_its_gateway_is_gone() {
  let files = Files::new("gone");
  let ([one, _two], ways, network) = two(&files).await;
  let client = files.client();
  let mut open = client.open(network.address).await.expect("a connection");
  open.get("/").await.expect("an answer");
  ways[1].is_open.store(false, Ordering::Relaxed);
  network.to_the_second.store(true, Ordering::Relaxed);
  drop(one);
  let start = Instant::now();
  let answer = timeout(SOON, open.get("/")).await;
  assert!(matches!(answer, Ok(Err(_))), "the connection is gone");
  assert_eq!(
    open.quic.close_reason(),
    Some(quinn::ConnectionError::Reset)
  );
  assert!(start.elapsed().as_secs() < 2, "{:?}", start.elapsed());
  let mut again = client.open(network.address).await.expect("a connection");
  again.get("/").await.expect("an answer");
}

#[tokio::test]
async fn a_connection_finishes_while_a_new_process_has_its_address() {
  // Also with an id that a load balancer knows, which both processes have.
  let fixed = "[quic]\nserver_id = \"0a0b0c\"";
  for more in ["", fixed] {
    let files = Files::new("process");
    let pool = format!("servers = [\"{}\"]", backend().await);
    let address = "127.0.0.1:0".parse().expect("an address");
    let text = files.config(address, &pool, &format!("{METRICS}\n{more}"), "", "");
    let config = Config::parse(&text).expect("a config");
    let old = Gateway::start(config.clone()).await.expect("a gateway");
    let address = old.addresses().await[0];
    let client = files.client();
    let mut open = client.open(address).await.expect("a connection");
    open.get("/").await.expect("an answer");

    let sockets = old.sockets().all().expect("sockets").into_iter().collect();
    let before = Before {
      sockets: Sockets::given(sockets),
      run: Some(old.run()),
    };
    let new = Gateway::prepare(config, before).await.expect("a gateway");
    let way = Arc::new(Way {
      me: Name::try_from("new").expect("a name"),
      other: OnceLock::from(Arc::downgrade(&old)),
      is_open: AtomicBool::new(true),
      is_older: true,
    });
    new.work_with(way);
    new.open().await.expect("the same addresses");
    old.give_away();
    assert_eq!(new.addresses().await, [address]);
    for _ in 0..3 {
      check_big(&open.get("/big").await.expect("the whole answer"));
    }
    let stop = {
      let old = Arc::clone(&old);
      tokio::spawn(async move { old.stop().await })
    };
    let mut other = client.open(address).await.expect("a connection");
    other.get("/").await.expect("an answer");
    wait_for(&new, "http3_connections_total 1").await;
    drop(open);
    timeout(SOON, stop).await.expect("in time").expect("a stop");
  }
}
