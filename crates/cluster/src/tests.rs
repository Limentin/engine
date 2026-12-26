use std::time::Duration;

use super::*;

/// Remembers what it heard, and answers with its name.
struct Ears {
  name: &'static str,
  heard: Mutex<Vec<(String, String)>>,
}

impl Host for Ears {
  fn hear(&self, from: &Name, news: Bytes) {
    let news = String::from_utf8_lossy(&news).into_owned();
    lock(&self.heard).push((from.to_string(), news));
  }

  fn answer(&self, from: &Name, question: Bytes) -> Answering {
    let answer = format!(
      "{} to {from}: {}",
      self.name,
      String::from_utf8_lossy(&question)
    );
    Box::pin(async move { answer.into() })
  }

  fn everything(&self) -> Vec<Bytes> {
    vec![format!("all of {}", self.name).into()]
  }

  fn carry(&self, from: &Name, carried: Carried<'_>) {
    let bytes = String::from_utf8_lossy(carried.bytes).into_owned();
    lock(&self.heard).push((from.to_string(), bytes));
  }
}

struct Gateway {
  ears: Arc<Ears>,
  cluster: Arc<Cluster>,
}

fn free_port() -> u16 {
  let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
  listener.local_addr().expect("an address").port()
}

fn secrets(name: &str, text: &str) -> Secrets {
  let file = format!("limentin-cluster-{}-{name}", std::process::id());
  let file = std::env::temp_dir().join(file);
  std::fs::write(&file, text).expect("a file");
  let secrets = Secrets::load(&file).expect("a secret");
  let _ = std::fs::remove_file(file);
  secrets
}

async fn start(name: &'static str, ports: &[(&str, u16)], secret: &str) -> Gateway {
  let as_name = |name: &str| Name::try_from(name).expect("a name");
  let own = ports.iter().find(|(other, _)| *other == name);
  let (_, port) = own.expect("one of them");
  let members = ports.iter().map(|(name, port)| {
    let address = format!("127.0.0.1:{port}");
    (as_name(name), address.parse().expect("an address"))
  });
  let config = Config {
    name: as_name(name),
    listen: ([127, 0, 0, 1], *port).into(),
    secret_file: "unused".into(),
    members: Members::Listed(members.collect()),
    same_config: true,
    addresses: Vec::new(),
    silence: Duration::from_secs(1),
  };
  let ears = Arc::new(Ears {
    name,
    heard: Mutex::default(),
  });
  let host: Weak<dyn Host> = Arc::downgrade(&ears) as _;
  let secrets = secrets(&port.to_string(), secret);
  let cluster = Cluster::open(&config, &secrets, host).await;
  let cluster = cluster.expect("a cluster");
  cluster.start(&config.members);
  Gateway { ears, cluster }
}

async fn until(what: &str, is_so: impl Fn() -> bool) {
  for _ in 0..500 {
    if is_so() {
      return;
    }
    sleep(Duration::from_millis(10)).await;
  }
  assert!(is_so(), "{what}");
}

const SECRET: &str = "0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn they_find_each_other_tell_news_and_answer_questions() {
  let ports = [("a", free_port()), ("b", free_port()), ("c", free_port())];
  let a = start("a", &ports, SECRET).await;
  let b = start("b", &ports, SECRET).await;
  let c = start("c", &ports, SECRET).await;
  until("everybody is here", || {
    [&a, &b, &c].iter().all(|one| one.cluster.here().len() == 2)
  })
  .await;
  a.cluster.tell(&Bytes::from_static(b"one"));
  a.cluster.tell(&Bytes::from_static(b"two"));
  for one in [&b, &c] {
    let said = || -> Vec<String> {
      let heard = lock(&one.ears.heard);
      let of_a = heard.iter().filter(|(from, _)| from == "a");
      of_a.map(|(_, news)| news.clone()).collect()
    };
    until("the news", || said().len() == 3).await;
    assert_eq!(said(), ["all of a", "one", "two"], "in this order");
  }
  let question = Bytes::from_static(b"who?");
  let answers = a.cluster.ask(&question, Duration::from_secs(5)).await;
  let mut answers: Vec<_> = answers.into_iter().filter_map(|(_, said)| said).collect();
  answers.sort_unstable();
  assert_eq!(answers, ["b to a: who?", "c to a: who?"]);

  let carried = Carried {
    kind: 0,
    port: 443,
    client: ([10, 0, 0, 1], 5).into(),
    to: None,
    bytes: b"a datagram",
  };
  let c_name = Name::try_from("c").expect("a name");
  assert!(a.cluster.pass_on(&c_name, &carried));
  until("the datagram", || {
    let heard = lock(&c.ears.heard);
    heard.contains(&("a".to_owned(), "a datagram".to_owned()))
  })
  .await;

  c.cluster.stop();
  until("one is gone", || a.cluster.here().len() == 1).await;
  assert!(!a.cluster.pass_on(&c_name, &carried));
  drop(c);
  let _again = start("c", &ports, SECRET).await;
  until("it is back", || a.cluster.here().len() == 2).await;
}

#[tokio::test]
async fn a_new_secret_comes_without_a_pause_and_a_wrong_one_gets_nobody_in() {
  let ports = [("a", free_port()), ("b", free_port())];
  let a = start(
    "a",
    &ports,
    &format!("{SECRET}\nthe-next-secret-the-next-secret-1"),
  )
  .await;
  let b = start(
    "b",
    &ports,
    &format!("the-next-secret-the-next-secret-1\n{SECRET}"),
  )
  .await;
  until("both are here", || {
    a.cluster.here().len() == 1 && b.cluster.here().len() == 1
  })
  .await;
  drop(b);
  until("it is gone", || a.cluster.here().is_empty()).await;
  let stranger = start("b", &ports, "a-secret-that-nobody-else-has-1234").await;
  sleep(Duration::from_millis(500)).await;
  assert!(a.cluster.here().is_empty() && stranger.cluster.here().is_empty());
  let heard = lock(&stranger.ears.heard).clone();
  assert!(heard.is_empty(), "{heard:?}");
}

#[tokio::test]
async fn somebody_who_is_silent_is_gone() {
  let ports = [("a", free_port()), ("b", free_port())];
  let a = start("a", &ports, SECRET).await;
  // It takes connections and never says a word.
  let silent = TcpListener::bind(("127.0.0.1", ports[1].1)).await;
  let silent = silent.expect("the port");
  sleep(Duration::from_millis(200)).await;
  assert!(a.cluster.here().is_empty());
  drop(silent);
  let b = start("b", &ports, SECRET).await;
  until("now it is here", || a.cluster.here().len() == 1).await;
  assert_eq!(b.cluster.status().len(), 1);
}

#[tokio::test]
async fn two_with_the_same_name_do_not_talk() {
  let (one, other) = (free_port(), free_port());
  let a = start("a", &[("a", one), ("b", other)], SECRET).await;
  let same = start("a", &[("a", other), ("b", one)], SECRET).await;
  sleep(Duration::from_millis(400)).await;
  assert!(a.cluster.here().is_empty() && same.cluster.here().is_empty());
}
