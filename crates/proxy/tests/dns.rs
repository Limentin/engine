//! DNS questions through a real gateway, with real sockets on both sides.
#![cfg(test)]

mod tests {
  use std::fs;
  use std::net::SocketAddr;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
  use std::time::Duration;

  use http::{HeaderMap, Method};
  use limentin_config::Config;
  use limentin_dns::{Asked, ask, is_cut, records_of};
  use limentin_proxy::{Gateway, Question};
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream, UdpSocket};
  use tokio::time::{sleep, timeout};

  const SOON: Duration = Duration::from_secs(5);
  const ZONE: &str = r#"
    [[dns_zones]]
    name = "example.com"
    name_servers = ["ns1.example.com"]
    records = "ns1 A 192.0.2.53"
    names = [{ name = "www", sites = ["here"] }]
    [[sites]]
    name = "here"
    addresses = ["192.0.2.1", "2001:db8::1"]
  "#;

  async fn start(text: &str) -> Arc<Gateway> {
    let config = Config::parse(text).expect("a config");
    Gateway::start(config).await.expect("a gateway")
  }

  /// A gateway with these settings for DNS, and where it listens for UDP and for TCP.
  async fn dns(settings: &str, more: &str) -> (Arc<Gateway>, SocketAddr, SocketAddr) {
    let head = "[[dns]]\nname = \"names\"\nlisten = \"127.0.0.1:0\"";
    let gateway = start(&format!("{head}\n{settings}\n{ZONE}\n{more}")).await;
    let udp = gateway.udp_addresses().await[0];
    let tcp = gateway.addresses().await[0];
    (gateway, udp, tcp)
  }

  /// A gateway that asks this server.
  async fn in_front_of(server: SocketAddr, settings: &str) -> (Arc<Gateway>, SocketAddr) {
    let settings = format!("pool = \"other\"\nanswer_timeout_ms = 200\n{settings}");
    let pool = format!("[[pools]]\nname = \"other\"\nservers = [\"{server}\"]");
    let (gateway, udp, _) = dns(&settings, &pool).await;
    (gateway, udp)
  }

  fn question(name: &str, kind: &str) -> Vec<u8> {
    let asked = Asked::new(name, kind).expect("a question");
    ask(&asked, fastrand::u16(..))
  }

  /// `None` without an answer.
  async fn send(to: SocketAddr, bytes: &[u8]) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
    socket.connect(to).await.expect("an address");
    socket.send(bytes).await.expect("sent");
    let mut answer = vec![0; 4096];
    let wait = Duration::from_millis(4000);
    let length = timeout(wait, socket.recv(&mut answer)).await.ok()?;
    answer.truncate(length.expect("an answer"));
    Some(answer)
  }

  fn code(answer: &[u8]) -> u8 {
    answer.get(3).expect("a header") & 15
  }

  async fn records(to: SocketAddr, name: &str, kind: &str) -> Vec<String> {
    let answer = send(to, &question(name, kind)).await.expect("an answer");
    assert_eq!(code(&answer), 0, "{name}");
    records_of(&answer)
  }

  async fn failure(to: SocketAddr, name: &str) -> u8 {
    let answer = send(to, &question(name, "A")).await;
    code(&answer.expect("an answer"))
  }

  fn with_length(message: &[u8]) -> Vec<u8> {
    let length = u16::try_from(message.len()).expect("a short one");
    [&length.to_be_bytes(), message].concat()
  }

  async fn next(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let read = async {
      let mut answer = vec![0; usize::from(stream.read_u16().await.ok()?)];
      stream.read_exact(&mut answer).await.ok()?;
      Some(answer)
    };
    timeout(SOON, read).await.expect("in time")
  }

  /// How the other server behaves, if it isn't good.
  const SILENT: u8 = 1;
  const FAILS: u8 = 2;
  const CUTS: u8 = 3;
  const GUESSES: u8 = 4;

  struct Other {
    address: SocketAddr,
    mood: Arc<AtomicU8>,
    asked: Arc<AtomicUsize>,
  }

  /// The answer with one address, which is only for one second.
  fn answer_to(question: &[u8], address: [u8; 4]) -> Vec<u8> {
    let end = 12
      + question[12..]
        .iter()
        .position(|byte| *byte == 0)
        .expect("the root")
      + 5;
    let mut answer = question[..end].to_vec();
    answer[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
    answer.extend(address);
    answer
  }

  /// Another DNS server, over UDP and TCP at the same port.
  async fn other() -> Other {
    let (tcp, udp) = loop {
      let tcp = TcpListener::bind("127.0.0.1:0").await.expect("a port");
      let address = tcp.local_addr().expect("an address");
      if let Ok(udp) = UdpSocket::bind(address).await {
        break (tcp, udp);
      }
    };
    let other = Other {
      address: tcp.local_addr().expect("an address"),
      mood: Arc::default(),
      asked: Arc::default(),
    };
    let (mood, asked) = (Arc::clone(&other.mood), Arc::clone(&other.asked));
    tokio::spawn(async move {
      let mut bytes = [0; 4096];
      while let Ok((length, from)) = udp.recv_from(&mut bytes).await {
        asked.fetch_add(1, Ordering::Relaxed);
        let question = &bytes[..length];
        let mut answer = answer_to(question, [192, 0, 2, 7]);
        match mood.load(Ordering::Relaxed) {
          SILENT => continue,
          FAILS => answer[3] |= 2,
          CUTS => {
            answer[2] |= 2;
            answer[7] = 0;
            answer.truncate(answer.len() - 16);
          }
          GUESSES => {
            let mut wrong = answer_to(question, [6, 6, 6, 6]);
            wrong[0] ^= 1;
            let _ = udp.send_to(&wrong, from).await;
            wrong[0] ^= 1;
            wrong[13] ^= 1;
            let _ = udp.send_to(&wrong, from).await;
            let _ = udp.send_to(&wrong[..9], from).await;
          }
          _ => {}
        }
        sleep(Duration::from_millis(20)).await;
        let _ = udp.send_to(&answer, from).await;
      }
    });
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = tcp.accept().await {
        while let Some(question) = next(&mut stream).await {
          let answer = with_length(&answer_to(&question, [192, 0, 2, 8]));
          let _ = stream.write_all(&answer).await;
        }
      }
    });
    other
  }

  #[tokio::test]
  async fn our_own_zone_is_answered_over_udp_and_tcp() {
    let (_gateway, udp, tcp) = dns("", "").await;
    let mut loud = question("www.example.com", "A");
    loud[13..16].copy_from_slice(b"WwW");
    let answer = send(udp, &loud).await.expect("an answer");
    let found = records_of(&answer);
    assert_eq!(
      found,
      ["WwW.example.com. 30 IN A 192.0.2.1"],
      "as it was asked"
    );
    let found = records(udp, "www.example.com", "AAAA").await;
    assert_eq!(found, ["www.example.com. 30 IN AAAA 2001:db8::1"]);
    assert_eq!(failure(udp, "nothing.example.com").await, 3);
    assert_eq!(
      failure(udp, "example.net").await,
      5,
      "there is no pool for others"
    );

    // Two questions in one piece, and a third in very small ones.
    let mut stream = TcpStream::connect(tcp).await.expect("a connection");
    let one = with_length(&question("www.example.com", "A"));
    stream.write_all(&one.repeat(2)).await.expect("sent");
    for byte in one {
      stream.write_all(&[byte]).await.expect("sent");
      stream.flush().await.expect("sent");
    }
    for _ in 0..3 {
      let answer = next(&mut stream).await.expect("an answer");
      assert_eq!(records_of(&answer).len(), 1);
    }
    stream.shutdown().await.expect("the end");
    assert_eq!(next(&mut stream).await, None);
  }

  #[tokio::test]
  async fn many_who_ask_the_same_are_one_question_for_the_server() {
    let other = other().await;
    let (_gateway, udp) = in_front_of(other.address, "").await;
    let all = (0..20).map(|_| tokio::spawn(records(udp, "a.example.net", "A")));
    for one in all.collect::<Vec<_>>() {
      assert_eq!(
        one.await.expect("an answer"),
        ["a.example.net. 1 IN A 192.0.2.7"]
      );
    }
    assert_eq!(other.asked.load(Ordering::Relaxed), 1);
  }

  #[tokio::test]
  async fn what_is_too_long_for_udp_comes_over_tcp() {
    let other = other().await;
    other.mood.store(CUTS, Ordering::Relaxed);
    let (_gateway, udp) = in_front_of(other.address, "").await;
    for name in ["a.example.net", "b.example.net"] {
      let found = records(udp, name, "A").await;
      assert_eq!(found, [format!("{name}. 1 IN A 192.0.2.8")]);
    }
  }

  #[tokio::test]
  async fn whoever_guesses_is_not_believed() {
    let other = other().await;
    other.mood.store(GUESSES, Ordering::Relaxed);
    let (_gateway, udp) = in_front_of(other.address, "").await;
    let found = records(udp, "a.example.net", "A").await;
    assert_eq!(found, ["a.example.net. 1 IN A 192.0.2.7"]);
  }

  #[tokio::test]
  async fn an_old_answer_is_better_than_none() {
    let other = other().await;
    let (_gateway, udp) = in_front_of(other.address, "").await;
    records(udp, "a.example.net", "A").await;
    sleep(Duration::from_millis(1100)).await;
    for (mood, new) in [(SILENT, "b.example.net"), (FAILS, "c.example.net")] {
      other.mood.store(mood, Ordering::Relaxed);
      assert_eq!(failure(udp, new).await, 2);
      let found = records(udp, "a.example.net", "A").await;
      assert_eq!(found, ["a.example.net. 30 IN A 192.0.2.7"]);
    }
  }

  #[tokio::test]
  async fn the_next_server_is_asked_when_one_is_silent() {
    let (silent, good) = (other().await, other().await);
    silent.mood.store(SILENT, Ordering::Relaxed);
    let servers = format!("[\"{}\", \"{}\"]", silent.address, good.address);
    let pool = format!("[[pools]]\nname = \"other\"\nservers = {servers}");
    let settings = "pool = \"other\"\nanswer_timeout_ms = 200";
    let (_gateway, udp, _) = dns(settings, &pool).await;
    for name in ["a.example.net", "b.example.net", "c.example.net"] {
      assert_eq!(records(udp, name, "A").await.len(), 1, "{name}");
    }
    assert!(silent.asked.load(Ordering::Relaxed) > 0);
  }

  #[tokio::test]
  async fn strangers_get_only_our_zones_and_not_the_same_again_and_again() {
    let other = other().await;
    let settings = "clients = []\nsame_answers_per_second = 5\npool = \"other\"";
    let pool = format!(
      "[[pools]]\nname = \"other\"\nservers = [\"{}\"]",
      other.address
    );
    let (_gateway, udp, tcp) = dns(settings, &pool).await;
    assert_eq!(failure(udp, "a.example.net").await, 5);
    assert_eq!(other.asked.load(Ordering::Relaxed), 0);

    let asked = question("www.example.com", "A");
    let mut cut = 0;
    for _ in 0..40 {
      let answer = send(udp, &asked).await.expect("an answer");
      if is_cut(&answer) {
        assert!(answer.len() <= asked.len(), "nobody else can be hit harder");
        cut += 1;
      } else {
        assert_eq!(records_of(&answer).len(), 1);
      }
    }
    assert!((20..=35).contains(&cut), "{cut} of 40");
    // Whoever is real asks again like this.
    let mut stream = TcpStream::connect(tcp).await.expect("a connection");
    stream.write_all(&with_length(&asked)).await.expect("sent");
    let answer = next(&mut stream).await.expect("an answer");
    assert_eq!(records_of(&answer).len(), 1);
  }

  #[tokio::test]
  async fn rules_decide_about_each_question() {
    let settings = r#"
      rules = [
        { when = "dns.type == 'ANY'", refuse = true },
        { when = "dns.name == 'printer.example.com'", answer = { text = "10.0.0.9 fd00::9" } },
        { when = "dns.name ends_with '.ads.example'", answer = { text = "NXDOMAIN" } },
        { when = "dns.name == 'ns1.example.com'", limit = "few" },
      ]
    "#;
    let limiter =
      "[[limiters]]\nname = \"few\"\nby = \"dns.client\"\nrequests = 1\nseconds = 60\nburst = 1";
    let (gateway, udp, tcp) = dns(settings, limiter).await;
    let answer = send(udp, &question("www.example.com", "ANY")).await;
    assert_eq!(code(&answer.expect("an answer")), 5);
    let found = records(udp, "printer.example.com", "AAAA").await;
    assert_eq!(found, ["printer.example.com. 60 IN AAAA fd00::9"]);
    assert_eq!(failure(udp, "a.ads.example").await, 3);

    // One and one more. Then UDP says that TCP may help, but there it is the same limit.
    let asked = question("ns1.example.com", "A");
    let mut stream = TcpStream::connect(tcp).await.expect("a connection");
    let mut said = Vec::new();
    for _ in 0..3 {
      let answer = send(udp, &asked).await.expect("an answer");
      said.push(is_cut(&answer));
    }
    assert_eq!(said, [false, false, true]);
    stream.write_all(&with_length(&asked)).await.expect("sent");
    assert_eq!(code(&next(&mut stream).await.expect("an answer")), 5);

    let explained = |url: &str| {
      let question = Question {
        method: Method::GET,
        url: url.parse().expect("an address"),
        headers: HeaderMap::new(),
        client: None,
      };
      gateway.explain(question).expect("an answer").join("\n")
    };
    let text = explained("dns://localhost:0/x.ads.example");
    assert!(text.contains("the rule answers NXDOMAIN"), "{text}");
    let text = explained("dns://localhost:0/www.example.com?type=AAAA");
    assert!(text.contains("site here is up"), "{text}");
    assert!(text.contains("AAAA 2001:db8::1"), "{text}");
    let text = explained("dns://localhost:0/example.net");
    assert!(text.contains("none of its zones"), "{text}");
  }

  #[tokio::test]
  async fn broken_questions_do_no_harm() {
    let (_gateway, udp, tcp) = dns("idle_seconds = 1", "").await;
    let good = question("www.example.com", "A");
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
    socket.connect(udp).await.expect("an address");
    for round in 0..300 {
      let mut bad = good.clone();
      for _ in 0..=round % 3 {
        let place = fastrand::usize(..bad.len());
        bad[place] = fastrand::u8(..);
      }
      bad.truncate(fastrand::usize(..=bad.len()));
      if bad.is_empty() {
        continue;
      }
      let _ = socket.send(&bad).await;
      if round % 10 == 0 {
        let mut stream = TcpStream::connect(tcp).await.expect("a connection");
        let _ = stream.write_all(&with_length(&bad)).await;
        let _ = stream.write_all(&bad).await;
      }
    }
    // An answer is no question, or two servers could talk for ever.
    let mut answer = good.clone();
    answer[2] |= 0x80;
    let _ = socket.send(&answer).await;
    assert_eq!(records(udp, "www.example.com", "A").await.len(), 1);

    // Whoever says nothing more, or only a part, has to leave.
    let mut silent = TcpStream::connect(tcp).await.expect("a connection");
    silent.write_all(&[0]).await.expect("sent");
    assert_eq!(next(&mut silent).await, None);
  }

  async fn https(to: SocketAddr, request: &[u8]) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(to).await.expect("a connection");
    stream.write_all(request).await.expect("sent");
    let mut answer = Vec::new();
    let read = timeout(SOON, stream.read_to_end(&mut answer)).await;
    read.expect("in time").expect("an answer");
    let end = answer.windows(4).position(|four| four == b"\r\n\r\n");
    let body = answer.split_off(end.expect("a head") + 4);
    (String::from_utf8(answer).expect("text"), body)
  }

  #[tokio::test]
  async fn a_route_answers_questions_too() {
    let text = format!(
      r#"
      {ZONE}
      [[dns]]
      name = "names"
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      routes = [{{ path = "/dns-query", dns = "names" }}]
      "#
    );
    let gateway = start(&text).await;
    let web = gateway.addresses().await[0];
    let asked = question("www.example.com", "A");
    let post = |body: &[u8]| {
      let head = format!(
        "POST /dns-query HTTP/1.1\r\nhost: a\r\nconnection: close\r\ncontent-type: \
         application/dns-message\r\ncontent-length: {}\r\n\r\n",
        body.len()
      );
      [head.as_bytes(), body].concat()
    };
    let (head, body) = https(web, &post(&asked)).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(head.contains("cache-control: max-age=30"), "{head}");
    assert!(
      head.contains("content-type: application/dns-message"),
      "{head}"
    );
    assert_eq!(records_of(&body), ["www.example.com. 30 IN A 192.0.2.1"]);
    for (request, status) in [
      (post(b"what?"), 400),
      (post(&vec![0; 5000]), 413),
      (
        b"GET /dns-query HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n".to_vec(),
        400,
      ),
    ] {
      let (head, _) = https(web, &request).await;
      assert!(head.starts_with(&format!("HTTP/1.1 {status}")), "{head}");
    }
  }

  #[tokio::test]
  async fn a_pool_with_tls_is_asked_over_tls() {
    let folder = std::env::temp_dir().join(format!("limentin-dns-{}", std::process::id()));
    fs::create_dir_all(&folder).expect("a folder");
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().expect("a key");
    let authority = CertifiedIssuer::self_signed(params, key).expect("an authority");
    fs::write(folder.join("ca.pem"), authority.pem()).expect("a file");
    let key = KeyPair::generate().expect("a key");
    let params = CertificateParams::new(["dns.test".to_owned()]).expect("hosts");
    let certificate = params.signed_by(&key, &authority).expect("a certificate");
    fs::write(folder.join("a.pem"), certificate.pem()).expect("a file");
    fs::write(folder.join("a.key"), key.serialize_pem()).expect("a file");
    let at = folder.display();
    let tls = format!(
      r#"
      [[certificates]]
      name = "a"
      certificate = "{at}/a.pem"
      key = "{at}/a.key"
      serve = ["*"]
      [[listeners]]
      address = "127.0.0.1:0"
      tls = {{ certificates = ["a"] }}
      [[dns]]
      name = "names"
      listen = "127.0.0.1:0"
      {ZONE}
      "#
    );
    let behind = start(&tls).await;
    assert!(behind.udp_addresses().await.is_empty());
    let address = behind.addresses().await[0];
    let front = format!(
      r#"
      [[dns]]
      name = "front"
      listen = "127.0.0.1:0"
      pool = "other"
      [[pools]]
      name = "other"
      servers = ["{address}"]
      tls = {{ authorities = "{at}/ca.pem", name = "dns.test" }}
      "#
    );
    let front = start(&front).await;
    let udp = front.udp_addresses().await[0];
    for kind in ["A", "AAAA"] {
      assert_eq!(records(udp, "www.example.com", kind).await.len(), 1);
    }
    let _ = fs::remove_dir_all(&folder);
  }
}
