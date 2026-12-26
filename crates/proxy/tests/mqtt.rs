//! Connected devices in a real gateway, with real sockets on both sides.
#![cfg(test)]

mod tests {
  use std::collections::HashMap;
  use std::fs;
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::{Arc, Mutex};
  use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

  use aws_lc_rs::hmac;
  use base64::Engine;
  use base64::prelude::BASE64_URL_SAFE_NO_PAD;
  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair,
  };
  use rustls::ClientConfig;
  use rustls::pki_types::pem::PemObject;
  use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
  use serde_json::json;
  use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::{sleep, timeout};
  use tokio_rustls::TlsConnector;

  const SOON: Duration = Duration::from_secs(5);
  /// `ann` with the password `secret`.
  const ANN: &str = "ann:$6$limentin$D7yec06cEZiPshVbrf7lbiECWs9tILrCJ1EvilX0fXOJE98AnAjhRem7HWxiyoQBUGJLNpOkS6hHNERhv.b0U0\n";
  const SECRET: &str = "a secret that has at least 32 characters";

  struct Folder(PathBuf);

  impl Folder {
    fn new(test: &str) -> Self {
      let folder = std::env::temp_dir().join(format!("limentin-mq-{}-{test}", std::process::id()));
      fs::create_dir_all(&folder).expect("a folder");
      Self(folder)
    }

    fn with(&self, name: &str, content: &str) -> String {
      let file = self.0.join(name);
      fs::write(&file, content).expect("a file");
      file.display().to_string()
    }
  }

  impl Drop for Folder {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  async fn packet(stream: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
    let first = timeout(SOON, stream.read_u8()).await.expect("in time");
    let mut packet = vec![first.ok()?];
    let mut length = 0;
    for index in 0..4 {
      let byte = stream.read_u8().await.ok()?;
      packet.push(byte);
      length |= usize::from(byte & 0x7f) << (7 * index);
      if byte & 0x80 == 0 {
        break;
      }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.ok()?;
    packet.extend(body);
    Some(packet)
  }

  fn text(text: &str) -> Vec<u8> {
    let length = u16::try_from(text.len()).expect("it is short");
    [&length.to_be_bytes(), text.as_bytes()].concat()
  }

  fn with_length(first: u8, body: &[u8]) -> Vec<u8> {
    let length = body.len();
    let low = u8::try_from(length % 128).expect("below 128");
    let high = u8::try_from(length / 128).expect("it is short");
    let mut packet = vec![first];
    if high == 0 {
      packet.push(low);
    } else {
      packet.extend([low | 0x80, high]);
    }
    packet.extend(body);
    packet
  }

  /// Version 4 is 3.1.1.
  fn connect(version: u8, client: &str, login: Option<(&str, &str)>) -> Vec<u8> {
    let mut body = text("MQTT");
    let flags = if login.is_some() { 0xc2 } else { 0x02 };
    body.extend([version, flags, 0, 60]);
    if version == 5 {
      body.push(0);
    }
    body.extend(text(client));
    if let Some((user, password)) = login {
      body.extend([text(user), text(password)].concat());
    }
    with_length(0x10, &body)
  }

  /// With QoS 1 and the number 7.
  fn publish(topic: &str, payload: &str) -> Vec<u8> {
    let body = [&text(topic)[..], &[0, 7], payload.as_bytes()].concat();
    with_length(0x32, &body)
  }

  /// Says yes to everybody, remembers what it hears, and answers a message with a `PUBACK` and
  /// the message itself.
  #[derive(Clone)]
  struct Broker {
    address: SocketAddr,
    /// By the first packet of each connection.
    heard: Arc<Mutex<Vec<Vec<Vec<u8>>>>>,
  }

  impl Broker {
    async fn start() -> Self {
      let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
      let broker = Self {
        address: listener.local_addr().expect("an address"),
        heard: Arc::default(),
      };
      let own = broker.clone();
      tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
          tokio::spawn(own.clone().serve(stream));
        }
      });
      broker
    }

    async fn serve(self, mut stream: TcpStream) {
      let mut number = None;
      let mut version = 4;
      loop {
        let mut first = [0];
        // Devices may be silent for longer than `packet` waits.
        if !matches!(stream.peek(&mut first).await, Ok(1)) {
          return;
        }
        let Some(packet) = packet(&mut stream).await else {
          return;
        };
        let answer = match packet[0] >> 4 {
          1 => {
            version = packet[8];
            if version == 5 {
              vec![0x20, 3, 0, 0, 0]
            } else {
              vec![0x20, 2, 0, 0]
            }
          }
          3 => {
            let mut back = packet.clone();
            back[0] = 0x30;
            // Without its number, as QoS 0 has none.
            let topic = 4 + usize::from(packet[3]);
            back.drain(topic..topic + 2);
            back[1] -= 2;
            [&[0x40, 2, 0, 7][..], &back].concat()
          }
          8 => {
            let options = usize::from(version == 5);
            let topics = [&packet[2..4], &vec![0; options][..], &[1]].concat();
            with_length(0x90, &topics)
          }
          _ => Vec::new(),
        };
        {
          let mut heard = self.heard.lock().expect("nobody panicked");
          let number = *number.get_or_insert_with(|| {
            heard.push(Vec::new());
            heard.len() - 1
          });
          heard[number].push(packet);
        }
        if stream.write_all(&answer).await.is_err() {
          return;
        }
      }
    }

    fn heard(&self) -> Vec<Vec<Vec<u8>>> {
      self.heard.lock().expect("nobody panicked").clone()
    }

    fn clients(&self) -> Vec<String> {
      let name = |talk: &Vec<Vec<u8>>| {
        let first = talk.first().expect("a first packet");
        let at = if first[8] == 5 { 13 } else { 12 };
        let length = usize::from(first[at + 1]);
        String::from_utf8_lossy(&first[at + 2..at + 2 + length]).into_owned()
      };
      self.heard().iter().map(name).collect()
    }

    /// Of all connections.
    async fn wait_for(&self, wanted: &[u8]) {
      let start = Instant::now();
      while !self.heard().concat().iter().any(|packet| packet == wanted) {
        assert!(start.elapsed() < SOON, "{wanted:?} in {:?}", self.heard());
        sleep(Duration::from_millis(5)).await;
      }
    }
  }

  fn config(brokers: &[&Broker], more: &str) -> String {
    let brokers = brokers.iter().map(|one| one.address.to_string());
    let brokers: Vec<String> = brokers.collect();
    format!(
      r#"
      [[pools]]
      name = "brokers"
      servers = {brokers:?}
      [[mqtt]]
      name = "devices"
      listen = "127.0.0.1:0"
      pool = "brokers"
      {more}
      "#
    )
  }

  async fn gateway(text: &str) -> (Arc<Gateway>, SocketAddr) {
    let config = Config::parse(text).expect("a config");
    let gateway = Gateway::start(config).await.expect("a gateway");
    let address = gateway.addresses().await[0];
    (gateway, address)
  }

  async fn ask<S>(mut stream: S, question: &[u8]) -> (S, Option<Vec<u8>>)
  where
    S: AsyncRead + AsyncWrite + Unpin,
  {
    stream.write_all(question).await.expect("sent");
    let answer = packet(&mut stream).await;
    (stream, answer)
  }

  async fn come(address: SocketAddr, question: &[u8]) -> (TcpStream, Option<Vec<u8>>) {
    let stream = TcpStream::connect(address).await.expect("a connection");
    ask(stream, question).await
  }

  const YES: &[u8] = &[0x20, 2, 0, 0];

  #[tokio::test]
  async fn a_device_always_comes_back_to_its_broker() {
    let brokers = [Broker::start().await, Broker::start().await];
    let (_gateway, address) = gateway(&config(&[&brokers[0], &brokers[1]], "")).await;
    for _ in 0..3 {
      for device in 0..20 {
        let hello = connect(4, &format!("device-{device}"), None);
        let (_, answer) = come(address, &hello).await;
        assert_eq!(answer.as_deref(), Some(YES));
      }
    }
    let mut homes: HashMap<String, usize> = HashMap::new();
    for (index, broker) in brokers.iter().enumerate() {
      let clients = broker.clients();
      assert!(clients.len() >= 3, "both have some");
      for client in clients {
        assert_eq!(*homes.entry(client).or_insert(index), index);
      }
    }
    assert_eq!(homes.len(), 20);
  }

  #[tokio::test]
  async fn a_broker_that_is_gone_is_skipped_and_without_any_there_is_a_no() {
    let good = Broker::start().await;
    let gone = Broker {
      address: {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
        listener.local_addr().expect("an address")
      },
      heard: Arc::default(),
    };
    let (_gateway, address) = gateway(&config(&[&good, &gone], "")).await;
    for device in 0..10 {
      let hello = connect(4, &format!("device-{device}"), None);
      let (_, answer) = come(address, &hello).await;
      assert_eq!(answer.as_deref(), Some(YES));
    }
    let (_other, address) = gateway(&config(&[&gone], "")).await;
    let (_, answer) = come(address, &connect(4, "a", None)).await;
    assert_eq!(answer, Some(vec![0x20, 2, 0, 3]));
    let (_, answer) = come(address, &connect(5, "a", None)).await;
    assert_eq!(answer, Some(vec![0x20, 3, 0, 0x88, 0]));
  }

  #[tokio::test]
  async fn only_the_right_password_and_name_come_in() {
    let folder = Folder::new("password");
    let users = folder.with("users", ANN);
    let secret = folder.with("secret", "hidden\n");
    let more = format!(
      "passwords = {users:?}\nclient_is = \"${{user}}-1\"\n\
       broker_login = {{ user = \"gateway\", password_file = {secret:?} }}"
    );
    let broker = Broker::start().await;
    let (_gateway, address) = gateway(&config(&[&broker], &more)).await;
    for (client, login, code) in [
      ("ann-1", None, 4),
      ("ann-1", Some(("ann", "wrong")), 4),
      ("ann-1", Some(("bob", "secret")), 4),
      ("bob-1", Some(("ann", "secret")), 2),
      ("ann-1", Some(("ann", "secret")), 0),
    ] {
      let (_, answer) = come(address, &connect(4, client, login)).await;
      assert_eq!(answer, Some(vec![0x20, 2, 0, code]), "{client} {login:?}");
    }
    let heard = broker.heard();
    let expected = connect(4, "ann-1", Some(("gateway", "hidden")));
    assert_eq!(heard, [[expected]]);
  }

  #[tokio::test]
  async fn a_token_says_who_a_device_is_and_what_it_may_do() {
    let folder = Folder::new("token");
    let secret = folder.with("secret", SECRET);
    let tokens = format!(
      "[[tokens]]\nname = \"plant\"\nissuer = \"https://id.test\"\naudience = \"mqtt\"\n\
       secret_file = {secret:?}\n"
    );
    let more = r#"
      tokens = "plant"
      groups = [{ name = "all", publish = ["${token.plant}/#"] }]
    "#;
    let broker = Broker::start().await;
    let (_gateway, address) = gateway(&(tokens + &config(&[&broker], more))).await;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.expect("a time after 1970").as_secs();
    let encode = |value: String| BASE64_URL_SAFE_NO_PAD.encode(value);
    let claims = json!({
      "iss": "https://id.test", "aud": "mqtt", "sub": "pump", "exp": now + 60, "plant": "north",
    });
    let head = encode(json!({"alg": "HS256"}).to_string());
    let text = format!("{head}.{}", encode(claims.to_string()));
    let key = hmac::Key::new(hmac::HMAC_SHA256, SECRET.as_bytes());
    let seal = hmac::sign(&key, text.as_bytes());
    let token = format!("{text}.{}", BASE64_URL_SAFE_NO_PAD.encode(seal.as_ref()));
    let (_, answer) = come(address, &connect(4, "a", Some(("a", "x.y.z")))).await;
    assert_eq!(answer, Some(vec![0x20, 2, 0, 4]));
    let (device, answer) = come(address, &connect(4, "a", Some(("a", &token)))).await;
    assert_eq!(answer.as_deref(), Some(YES));
    let mut messages = publish("south/a", "1");
    messages.extend(publish("north/a", "2"));
    let (_device, _) = ask(device, &messages).await;
    broker.wait_for(&publish("north/a", "2")).await;
    assert_eq!(broker.heard().concat().len(), 2, "nothing about the south");
  }

  const PUMPS: &str = r#"
    [[mqtt.groups]]
    name = "pumps"
    when = "mqtt.client ~ \"^pump-\""
    publish = ["plant/${mqtt.client}/#"]
    subscribe = ["plant/${mqtt.client}/#", "news"]
  "#;

  #[tokio::test]
  async fn a_device_only_uses_its_own_topics() {
    let broker = Broker::start().await;
    let (gateway, address) = gateway(&config(&[&broker], PUMPS)).await;
    let (_, answer) = come(address, &connect(4, "fan-1", None)).await;
    assert_eq!(answer, Some(vec![0x20, 2, 0, 5]), "no group is for it");

    let (device, answer) = come(address, &connect(4, "pump-1", None)).await;
    assert_eq!(answer.as_deref(), Some(YES));
    let (device, answer) = ask(device, &publish("plant/pump-2/state", "on")).await;
    assert_eq!(answer, Some(vec![0x40, 2, 0, 7]), "it doesn't come again");
    let (mut device, answer) = ask(device, &publish("plant/pump-1/state", "on")).await;
    assert_eq!(answer, Some(vec![0x40, 2, 0, 7]));
    let echo = packet(&mut device).await.expect("its own message");
    assert_eq!(echo[0], 0x30);
    let ask_for = |topics: &[&str]| {
      let topics = topics.iter().flat_map(|topic| [text(topic), vec![0]]);
      let body = [vec![0, 9], topics.collect::<Vec<_>>().concat()].concat();
      with_length(0x82, &body)
    };
    let (device, answer) = ask(device, &ask_for(&["#", "news"])).await;
    assert_eq!(answer, Some(vec![0x90, 4, 0, 9, 0x80, 1]));
    let (_device, answer) = ask(device, &ask_for(&["plant/+/state"])).await;
    assert_eq!(answer, Some(vec![0x90, 3, 0, 9, 0x80]));
    let heard = broker.heard().concat();
    assert_eq!(heard.len(), 3, "{heard:?}");
    assert_eq!(heard[2], ask_for(&["news"]));

    let status = gateway.status();
    let mqtt = &status.mqtt[0];
    let group = &mqtt.groups[0];
    assert_eq!((group.active, group.published, group.delivered), (1, 1, 1));
    assert_eq!((group.refused_messages, group.refused_filters), (1, 2));
    assert_eq!(mqtt.refused.get("not allowed"), Some(&1));
  }

  #[tokio::test]
  async fn a_name_with_a_wildcard_gives_no_rights() {
    let broker = Broker::start().await;
    let groups = r#"groups = [{ name = "g", publish = ["${mqtt.client}/a"] }]"#;
    let (_gateway, address) = gateway(&config(&[&broker], groups)).await;
    for (client, count) in [("+", 1), ("b", 2)] {
      let (device, _) = come(address, &connect(4, client, None)).await;
      let (_, answer) = ask(device, &publish("b/a", "x")).await;
      assert_eq!(answer, Some(vec![0x40, 2, 0, 7]));
      let heard = broker.heard();
      assert_eq!(heard.last().map(Vec::len), Some(count), "{client}");
    }
  }

  #[tokio::test]
  async fn devices_leave_a_broker_that_is_drained_one_after_the_other() {
    let brokers = [Broker::start().await, Broker::start().await];
    let both = [&brokers[0], &brokers[1]];
    let text = config(&both, "drain_seconds = 2");
    let (gateway, address) = gateway(&text).await;
    let mut devices = Vec::new();
    for device in 0..30 {
      let hello = connect(5, &format!("device-{device}"), None);
      let (stream, answer) = come(address, &hello).await;
      assert_eq!(answer.map(|answer| answer[0]), Some(0x20));
      devices.push((hello, stream));
    }
    let (staying, leaving) = (brokers[0].clients().len(), brokers[1].clients().len());
    assert_eq!(staying + leaving, 30);
    let old = format!("{:?}", brokers[1].address.to_string());
    let new = format!("{{ address = {old}, state = \"drain\" }}");
    let drained = Config::parse(&text.replace(&old, &new)).expect("a config");
    gateway.apply(drained).await.expect("applied");

    let start = Instant::now();
    let mut left = Vec::new();
    let mut waiting = tokio::task::JoinSet::new();
    for (hello, mut stream) in devices {
      waiting.spawn(async move {
        let goodbye = timeout(SOON, stream.read_u8()).await;
        let goodbye = goodbye.ok()?.expect("a goodbye");
        assert_eq!(goodbye, 0xe0);
        Some((start.elapsed(), hello))
      });
    }
    while let Some(done) = waiting.join_next().await {
      left.extend(done.expect("no panic"));
    }
    assert_eq!(left.len(), leaving);
    let times = left.iter().map(|(time, _)| *time);
    let (first, last) = (times.clone().min(), times.max());
    let spread = last.expect("some left") - first.expect("some left");
    assert!(spread > Duration::from_millis(500), "{spread:?}");
    brokers[1].wait_for(&[0xe0, 0]).await;
    for (_, hello) in left {
      let (_, answer) = come(address, &hello).await;
      assert_eq!(answer.map(|answer| answer[0]), Some(0x20));
    }
    assert_eq!(brokers[0].clients().len(), 30, "the others are here now");
  }

  #[tokio::test]
  async fn rules_choose_brokers_and_limit_devices() {
    let (usual, special) = (Broker::start().await, Broker::start().await);
    let more = format!(
      r#"
      rules = [
        {{ limit = "each" }},
        {{ when = "mqtt.client ~ \"^vip\"", pool = "special" }},
        {{ when = "mqtt.version == \"5.0\"", refuse = true }},
      ]
      [[limiters]]
      name = "each"
      by = "${{mqtt.client}}"
      requests = 2
      seconds = 60
      [[pools]]
      name = "special"
      servers = ["{}"]
      "#,
      special.address
    );
    let (_gateway, address) = gateway(&config(&[&usual], &more)).await;
    let mut codes = Vec::new();
    for client in ["vip-1", "a", "a", "a", "b"] {
      let (_, answer) = come(address, &connect(4, client, None)).await;
      codes.push(answer.expect("an answer")[3]);
    }
    assert_eq!(codes, [0, 0, 0, 3, 0]);
    assert_eq!(special.clients(), ["vip-1"]);
    let (_, answer) = come(address, &connect(5, "c", None)).await;
    assert_eq!(answer, Some(vec![0x20, 3, 0, 0x87, 0]));
  }

  #[tokio::test]
  async fn nonsense_is_refused_and_silence_ends() {
    let broker = Broker::start().await;
    let limits = "connections = 1\n[limits]\nheader_timeout_seconds = 1\n";
    let (gateway, address) = gateway(&config(&[&broker], limits)).await;
    for nonsense in [
      &b"GET / HTTP/1.1\r\n\r\n"[..],
      b"\x16\x03\x01",
      b"\x10\x05",
      b"",
    ] {
      let (_, answer) = come(address, nonsense).await;
      assert_eq!(answer, None);
    }
    let mut old = connect(4, "a", None);
    old[8] = 3;
    let (_, answer) = come(address, &old).await;
    assert_eq!(answer, Some(vec![0x20, 2, 0, 1]));
    assert!(broker.heard().is_empty());

    let (_first, answer) = come(address, &connect(4, "a", None)).await;
    assert_eq!(answer.as_deref(), Some(YES));
    let mut second = TcpStream::connect(address).await.expect("a connection");
    let ended = second.read_u8().await;
    assert!(ended.is_err(), "there is only room for one");
    let refused = &gateway.status().mqtt[0].refused;
    assert_eq!(refused.get("too many"), Some(&1));
  }

  /// With the mask of zeros that the standard allows.
  fn frame(packet: &[u8]) -> Vec<u8> {
    let length = u8::try_from(packet.len()).expect("it is short");
    [&[0x82, 0x80 | length, 0, 0, 0, 0], packet].concat()
  }

  #[tokio::test]
  async fn browsers_come_over_a_websocket() {
    let broker = Broker::start().await;
    let web = r#"
      groups = [{ name = "web", publish = ["web"] }]
      [[virtual_servers]]
      name = "site"
      listen = "127.0.0.1:0"
      routes = [{ path = "/mqtt", mqtt = "devices" }]
    "#;
    let text = config(&[&broker], web).replacen("listen = \"127.0.0.1:0\"", "", 1);
    let (_gateway, address) = gateway(&text).await;
    let request = |protocol: &str| {
      format!(
        "GET /mqtt HTTP/1.1\r\nhost: a\r\nconnection: upgrade\r\nupgrade: websocket\r\n\
         sec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         sec-websocket-protocol: {protocol}\r\n\r\n"
      )
    };
    let start = async |request: String| {
      let mut stream = TcpStream::connect(address).await.expect("a connection");
      let sent = stream.write_all(request.as_bytes()).await;
      sent.expect("it is open");
      let mut head = Vec::new();
      while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.expect("a whole head"));
      }
      (stream, String::from_utf8(head).expect("a text"))
    };
    let (_, no) = start(request("chat")).await;
    assert!(no.starts_with("HTTP/1.1 426"), "{no}");
    let (_, no) = start("GET /mqtt HTTP/1.1\r\nhost: a\r\n\r\n".to_owned()).await;
    assert!(no.starts_with("HTTP/1.1 426"), "{no}");
    let (mut stream, yes) = start(request("mqtt")).await;
    assert!(yes.starts_with("HTTP/1.1 101"), "{yes}");
    assert!(yes.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "{yes}");
    assert!(yes.contains("sec-websocket-protocol: mqtt"), "{yes}");
    let hello = connect(4, "browser", None);
    // The borders of frames mean nothing.
    let (start, end) = hello.split_at(5);
    let both = [frame(start), frame(end)].concat();
    stream.write_all(&both).await.expect("it is open");
    let mut answer = [0; 6];
    stream.read_exact(&mut answer).await.expect("an answer");
    assert_eq!(answer, [0x82, 4, 0x20, 2, 0, 0]);
    let messages = [publish("other", "x"), publish("web", "y")].concat();
    let sent = stream.write_all(&frame(&messages)).await;
    sent.expect("it is open");
    broker.wait_for(&publish("web", "y")).await;
    let sent = stream.write_all(&frame(&[0xe0, 0])).await;
    sent.expect("it is open");
    let mut rest = Vec::new();
    let read = timeout(SOON, stream.read_to_end(&mut rest)).await;
    read.expect("in time").expect("a proper end");
    assert!(rest.ends_with(&[0x88, 2, 3, 0xe8]), "{rest:?}");
    assert_eq!(broker.heard().concat().len(), 3);
  }

  #[tokio::test]
  async fn a_certificate_says_which_name_a_device_has() {
    let folder = Folder::new("certificate");
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().expect("a key");
    let authority = CertifiedIssuer::self_signed(params, key).expect("an authority");
    folder.with("ca.pem", &authority.pem());
    let sign = |name: &str| {
      let key = KeyPair::generate().expect("a key");
      let mut params = CertificateParams::new([name.to_owned()]).expect("a name");
      params.distinguished_name.push(DnType::CommonName, name);
      params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
      ];
      let signed = params.signed_by(&key, &authority).expect("a certificate");
      (signed.pem(), key.serialize_pem())
    };
    let (certificate, key) = sign("mqtt.test");
    folder.with("own.pem", &certificate);
    folder.with("own.key", &key);
    let tls = r#"
      client_is = "${tls.client_name}"
      [[listeners]]
      address = "127.0.0.1:0"
      tls = { certificates = ["own"], client_certificates = { authorities = "DIR/ca.pem" } }
      [[certificates]]
      name = "own"
      certificate = "DIR/own.pem"
      key = "DIR/own.key"
    "#;
    let tls = tls.replace("DIR", &folder.0.display().to_string());
    let broker = Broker::start().await;
    let (_gateway, address) = gateway(&config(&[&broker], &tls)).await;

    let (certificate, key) = sign("pump-1");
    let mut roots = rustls::RootCertStore::empty();
    let own = CertificateDer::from_pem_slice(authority.pem().as_bytes());
    roots
      .add(own.expect("a certificate"))
      .expect("an authority");
    let certificate = CertificateDer::from_pem_slice(certificate.as_bytes());
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("a key");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
      .with_safe_default_protocol_versions()
      .expect("versions")
      .with_root_certificates(roots)
      .with_client_auth_cert(vec![certificate.expect("a certificate")], key);
    let mut config = config.expect("a client");
    config.alpn_protocols = vec![b"mqtt".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    for (name, code) in [("pump-1", 0), ("pump-2", 2)] {
      let stream = TcpStream::connect(address).await.expect("a connection");
      let host = ServerName::try_from("mqtt.test").expect("a host");
      let stream = connector.connect(host, stream).await.expect("TLS");
      let (_, answer) = ask(stream, &connect(4, name, None)).await;
      assert_eq!(answer, Some(vec![0x20, 2, 0, code]), "{name}");
    }
  }
}
