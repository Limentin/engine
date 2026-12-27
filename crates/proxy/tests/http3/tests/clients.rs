use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use limentin_authority::revoke;
use limentin_config::Config;
use limentin_proxy::Gateway;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

use super::tools::*;

#[tokio::test]
async fn a_request_goes_the_same_way_as_over_tcp() {
  let files = Files::new("same");
  let (_gateway, address) = files.gateway("", "", "").await;
  let mut open = files.client().open(address).await.expect("a connection");
  let answer = open.get("/a?b=c").await.expect("an answer");
  let text = answer.text();
  assert_eq!(answer.status, 200);
  assert!(text.starts_with("GET /a?b=c\n"), "{text}");
  for line in [
    "x-saw: 3 h3 yes shop.test",
    "x-client: 127.0.0.1",
    "x-forwarded-proto: https",
    "host: shop.test",
    "bytes: 0",
  ] {
    assert!(text.contains(line), "no {line:?} in {text}");
  }
  // A backend must not have to guess whether there is a body.
  assert!(!text.contains("transfer-encoding"), "{text}");
  assert!(answer.headers.contains_key("date"));
  let length = answer.headers["content-length"].to_str().expect("text");
  assert_eq!(length, answer.body.len().to_string());

  let mut other = get("/");
  *other.uri_mut() = "https://other.test/".parse().expect("an address");
  let answer = open.send(other, &[], None).await.expect("an answer");
  assert_eq!(answer.status, StatusCode::MISDIRECTED_REQUEST);
}

#[tokio::test]
async fn files_come_whole_whatever_their_size() {
  let files = Files::new("disk");
  let folder = files.0.join("site");
  fs::create_dir_all(&folder).expect("a folder");
  // In our memory, there once somebody wants it, and never.
  for size in [0, 5, 20_000, 200_000, 3_000_000] {
    let content: Vec<u8> = (0..size).map(|at| number(at)[1]).collect();
    fs::write(folder.join(size.to_string()), content).expect("a file");
  }
  let pool = format!("servers = [\"{}\"]", backend().await);
  let any = "127.0.0.1:0".parse().expect("an address");
  let config = files.config(any, &pool, "", "", "");
  let config = config.replacen("pool = ", &format!("files = {folder:?}, pool = "), 1);
  let gateway = Gateway::start(Config::parse(&config).expect("a config"));
  let gateway = gateway.await.expect("a gateway");
  let address = gateway.addresses().await[0];
  let mut open = files.client().open(address).await.expect("a connection");
  for size in [0, 5, 20_000, 200_000, 3_000_000, 200_000] {
    let answer = open.get(&format!("/{size}")).await.expect("an answer");
    let content = fs::read(folder.join(size.to_string())).expect("a file");
    assert!(answer.body == content, "{size}: {}", answer.body.len());
    assert_eq!(answer.headers["content-length"], size.to_string());
  }
  let answer = open.get("/other").await.expect("an answer");
  assert!(answer.text().starts_with("GET /other\n"));
}

#[tokio::test]
async fn bodies_and_trailers_get_through_in_both_directions() {
  let files = Files::new("bodies");
  let (gateway, address) = files.gateway("", "", "").await;
  let mut config = gateway.config();
  config.pools[0].http2 = true;
  gateway.apply(config).await.expect("a config");
  let mut open = files.client().open(address).await.expect("a connection");
  let pieces = vec![Bytes::from(vec![7; 100_000]); 40];
  let mut trailers = HeaderMap::new();
  trailers.insert("x-sum", "42".parse().expect("a value"));
  let answer = open.send(post("/"), &pieces, Some(trailers)).await;
  let answer = answer.expect("an answer");
  assert_eq!(answer.trailers.expect("trailers")["x-sum"], "42");
  let text = String::from_utf8_lossy(&answer.body).into_owned();
  assert!(text.contains("bytes: 4000000"), "{text}");
  assert!(text.contains("trailer x-sum: \"42\""), "{text}");
  check_big(&open.get("/big").await.expect("an answer"));
}

#[tokio::test]
async fn clients_over_tcp_hear_of_it_only_where_it_works() {
  let files = Files::new("announce");
  let (gateway, address) = files.gateway("", "", "").await;
  let answer = over_tcp(&files, address).await;
  let line = format!("alt-svc: h3=\":{}\"; ma=86400", address.port());
  assert!(answer.contains(&line), "{answer}");
  assert!(gateway.status().tls[0].http3);

  let mut off = gateway.config();
  off.listeners[0].http3 = limentin_config::Http3::Off;
  gateway.apply(off).await.expect("a config");
  let answer = over_tcp(&files, address).await;
  assert!(!answer.contains("alt-svc"), "{answer}");
  let client = files.client();
  let answer = timeout(Duration::from_millis(500), client.open(address)).await;
  assert!(!matches!(answer, Ok(Ok(_))), "it still answers");

  let (_gateway, address) = files.gateway("", "http3_port = 443", "").await;
  let answer = over_tcp(&files, address).await;
  assert!(answer.contains("alt-svc: h3=\":443\""), "{answer}");
}

#[tokio::test]
async fn a_taken_port_only_matters_to_those_who_asked() {
  let files = Files::new("taken");
  let (taken, port) = quiet_port().await;
  let (gateway, _) = files.gateway("", "", "").await;
  let mut config = gateway.config();
  let address = SocketAddr::from(([127, 0, 0, 1], port));
  config.listeners[0].address = address;
  config.virtual_servers[0].listen = vec![address];
  let notes = gateway.apply(config.clone()).await.expect("a config");
  assert!(notes[0].contains("no HTTP/3"), "{notes:?}");
  assert!(!over_tcp(&files, address).await.contains("alt-svc"));

  config.listeners[0].http3 = limentin_config::Http3::On;
  let error = gateway.apply(config.clone()).await.expect_err("a refusal");
  assert!(error.contains("HTTP/3"), "{error}");
  drop(taken);
  gateway.apply(config).await.expect("a config");
  assert!(over_tcp(&files, address).await.contains("alt-svc"));
}

#[tokio::test]
async fn a_download_survives_a_change_of_network() {
  let files = Files::new("move");
  let (gateway, address) = files.gateway(METRICS, "", "").await;
  let client = files.client();
  let mut open = client.open(address).await.expect("a connection");
  let first = client.endpoint.local_addr().expect("an address");
  let endpoint = client.endpoint.clone();
  let moving = async move {
    sleep(Duration::from_millis(60)).await;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
    endpoint.rebind(socket).expect("a new network");
  };
  let (answer, ()) = tokio::join!(open.get("/big"), moving);
  check_big(&answer.expect("the whole answer"));
  assert_ne!(client.endpoint.local_addr().expect("an address"), first);
  open.get("/").await.expect("an answer");
  wait_for(&gateway, "http3_moves_total 1").await;
  // Each thread of the gateway has a socket of its own, and the address of the client decides which
  // one gets its packets.
  for _ in 0..12 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
    client.endpoint.rebind(socket).expect("a new network");
    open.get("/").await.expect("an answer");
  }
  wait_for(&gateway, "http3_moves_total 13").await;
  wait_for(&gateway, "http3_connections_total 1").await;
}

#[tokio::test]
async fn early_data_is_for_safe_requests() {
  let files = Files::new("early");
  let (gateway, address) = files.gateway(METRICS, "", ", early_data = true").await;
  let client = files.client();
  let mut open = client.open(address).await.expect("a connection");
  let first = open.get("/").await.expect("an answer").text();
  assert!(!first.contains("early-data"), "{first}");
  let mut seen = 0;
  // The gateway may be done with the handshake before it looks at the request, and then nothing is
  // early any more. That is right too, but not every time.
  for number in 0..9 {
    let is_safe = number < 8 && seen == 0;
    let request = if is_safe { get("/") } else { post("/") };
    // The ticket comes after the handshake.
    sleep(Duration::from_millis(100)).await;
    let connecting = client.endpoint.connect(address, "shop.test");
    let connecting = connecting.expect("a connection");
    let (quic, accepted) = connecting.into_0rtt().expect("a ticket");
    let mut early = speak(quic).await;
    let answer = early.send(request, &[], None).await.expect("an answer");
    let text = answer.text();
    assert!(accepted.await, "the gateway refused early data");
    let is_early = text.contains("early-data: 1");
    assert!(is_safe || !is_early, "{text}");
    seen += usize::from(is_early);
    assert!(text.contains("x-saw: 3 h3 yes shop.test"), "{text}");
  }
  assert_eq!(seen, 1, "a safe request can be early");
  wait_for(&gateway, "http3_early_requests_total 1").await;

  let (_gateway, address) = files.gateway("", "", "").await;
  let client = files.client();
  client.open(address).await.expect("a connection");
  sleep(Duration::from_millis(100)).await;
  let connecting = client.endpoint.connect(address, "shop.test");
  let early = connecting.expect("a connection").into_0rtt();
  assert!(early.is_err(), "nobody allowed early data");
}

#[tokio::test]
async fn clients_prove_themselves_as_over_tcp() {
  let files = Files::new("mutual");
  let clients =
    r#", client_certificates = { authorities = "DIR/authority.pem", revoked = "DIR/revoked.pem" }"#;
  let (gateway, address) = files.gateway("", "", clients).await;
  let stranger = files.client().open(address).await;
  let refused = match stranger {
    Err(_) => true,
    // The client is ready before the gateway has looked at its certificate.
    Ok(mut open) => open.get("/").await.is_err(),
  };
  assert!(refused, "a client without a certificate got in");
  let client = Client::new(files.tls(true));
  let mut open = client.open(address).await.expect("a connection");
  let text = open.get("/").await.expect("an answer").text();
  assert!(text.contains("client-cert: :"), "{text}");

  revoke(&files.0, "me").expect("a list");
  gateway.apply(gateway.config()).await.expect("the new list");
  timeout(SOON, open.quic.closed())
    .await
    .expect("the end of the connection");
}

#[tokio::test]
async fn a_listener_can_insist_on_post_quantum_keys() {
  let files = Files::new("quantum");
  let tls = r#", min_version = "1.3", post_quantum = "required""#;
  let (gateway, address) = files.gateway("", "", tls).await;
  files.client().open(address).await.expect("a connection");
  let mut classic = files.tls(false);
  let mut provider = rustls::crypto::aws_lc_rs::default_provider();
  provider
    .kx_groups
    .retain(|group| group.name() == rustls::NamedGroup::X25519);
  classic = {
    let mut roots = rustls::RootCertStore::empty();
    let pem = fs::read(files.0.join("authority.pem")).expect("a file");
    let authority = rustls::pki_types::pem::PemObject::from_pem_slice(&pem).expect("PEM");
    roots.add(authority).expect("an authority");
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
      .with_protocol_versions(&[&rustls::version::TLS13])
      .expect("versions")
      .with_root_certificates(roots)
      .with_no_client_auth();
    config.alpn_protocols = classic.alpn_protocols;
    config
  };
  let classic = Client::new(classic);
  assert!(classic.open(address).await.is_err(), "it got in");
  let tls = &gateway.status().tls[0];
  assert_eq!((tls.connections, tls.post_quantum), (1, 1));

  // The same client where it is only preferred.
  let (gateway, address) = files.gateway("", "", "").await;
  classic.open(address).await.expect("a connection");
  sleep(Duration::from_millis(50)).await;
  let tls = &gateway.status().tls[0];
  assert_eq!((tls.connections, tls.post_quantum), (1, 0));
}

#[tokio::test]
async fn one_client_gets_only_so_many_connections() {
  let files = Files::new("many");
  let more = format!("{METRICS}\n[quic]\nconnections_per_client = 2");
  let (gateway, address) = files.gateway(&more, "", "").await;
  let client = files.client();
  let first = client.open(address).await.expect("a connection");
  let _second = client.open(address).await.expect("a connection");
  wait_for(&gateway, "http3_connections_active 2").await;
  let third = client.open(address).await;
  assert!(third.is_err(), "it got a third one");
  wait_for(&gateway, "http3_connections_refused_total 1").await;
  first.quic.close(0_u32.into(), b"");
  wait_for(&gateway, "http3_connections_active 1").await;
  client.open(address).await.expect("its place is free again");
}

#[tokio::test]
async fn every_address_can_be_checked_first() {
  let files = Files::new("check");
  let more = format!("{METRICS}\n[quic]\naddress_check = \"always\"");
  let (gateway, address) = files.gateway(&more, "", "").await;
  let mut open = files.client().open(address).await.expect("a connection");
  assert_eq!(open.get("/").await.expect("an answer").status, 200);
  wait_for(&gateway, "http3_addresses_checked_total 1").await;
}

/// Passes datagrams on, and keeps the first one of the gateway.
async fn relay(gateway: SocketAddr) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
  let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
  let address = socket.local_addr().expect("an address");
  let task = tokio::spawn(async move {
    let mut client = None;
    let mut first = Vec::new();
    let mut bytes = vec![0; 65_536];
    loop {
      let next = timeout(Duration::from_secs(1), socket.recv_from(&mut bytes)).await;
      // Once it is silent, the test is over.
      let Ok(Ok((length, from))) = next else { break };
      if from == gateway {
        if first.is_empty() {
          first = bytes[..length].to_vec();
        }
        let to = client.expect("a client");
        socket.send_to(&bytes[..length], to).await.expect("sent");
      } else {
        client = Some(from);
        socket
          .send_to(&bytes[..length], gateway)
          .await
          .expect("sent");
      }
    }
    first
  });
  (address, task)
}

#[tokio::test]
async fn connection_ids_name_the_gateway() {
  let files = Files::new("id");
  let more = "[quic]\nserver_id = \"0a0b0c\"\nserver_id_rotation = 1";
  let (_gateway, address) = files.gateway(more, "", "").await;
  let (relay, first) = relay(address).await;
  let mut open = files.client().open(relay).await.expect("a connection");
  open.get("/").await.expect("an answer");
  drop(open);
  // A long header: one byte, the version, and both ids with their lengths.
  let first = first.await.expect("a packet");
  let start = 6 + usize::from(first[5]);
  let id = &first[start + 1..][..usize::from(first[start])];
  assert_eq!(id.len(), 12);
  assert_eq!(id[..4], [0b0010_1011, 10, 11, 12]);
}

#[tokio::test]
async fn an_answer_that_breaks_off_is_an_error() {
  let files = Files::new("cut");
  let (_gateway, address) = files.gateway("", "", "").await;
  let mut open = files.client().open(address).await.expect("a connection");
  assert!(open.get("/cut").await.is_err(), "it looks complete");
  assert_eq!(open.get("/").await.expect("an answer").status, 200);
}

#[tokio::test]
async fn a_client_that_loses_interest_frees_the_backend() {
  let files = Files::new("cancel");
  let (gateway, address) = files.gateway("", "", "").await;
  let mut open = files.client().open(address).await.expect("a connection");
  let mut stream = open.http.send_request(get("/never")).await.expect("sent");
  stream.finish().await.expect("sent");
  let active = || gateway.status().virtual_servers[0].active;
  let wait = async |number: usize| {
    let start = Instant::now();
    while active() != number {
      assert!(start.elapsed() < SOON, "{} are active", active());
      sleep(Duration::from_millis(5)).await;
    }
  };
  wait(1).await;
  stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
  wait(0).await;
  assert_eq!(open.get("/").await.expect("an answer").status, 200);
}

/// The same trick as with HTTP/2 (CVE-2023-44487): work for the backend that nobody waits for.
#[tokio::test]
async fn a_client_that_only_gives_up_has_to_go() {
  let files = Files::new("gives-up");
  let (_gateway, address) = files.gateway("", "", "").await;
  let open = files.client().open(address).await.expect("a connection");
  let mut ask = PLAIN;
  ask[3].1 = "/never";
  let give_up = async |number: usize| {
    for _ in 0..number {
      let Ok((mut send, mut receive)) = open.quic.open_bi().await else {
        return;
      };
      let _ = send.write_all(&head(&ask)).await;
      let _ = send.finish();
      sleep(Duration::from_millis(1)).await;
      let _ = receive.stop(quinn::VarInt::from_u32(0x10c));
    }
  };
  give_up(100).await;
  assert!(open.quic.close_reason().is_none(), "a few are normal");
  give_up(400).await;
  let closed = timeout(SOON, open.quic.closed()).await.expect("an end");
  // Its name is H3_EXCESSIVE_LOAD.
  assert!(closed.to_string().contains("263"), "{closed}");
}

#[tokio::test]
async fn open_requests_finish_when_the_gateway_stops() {
  let files = Files::new("stop");
  let (gateway, address) = files.gateway("", "", "").await;
  let client = files.client();
  let mut open = client.open(address).await.expect("a connection");
  let mut idle = client.open(address).await.expect("a connection");
  idle.get("/").await.expect("an answer");
  let stop = async {
    sleep(Duration::from_millis(100)).await;
    let start = Instant::now();
    gateway.stop().await;
    start.elapsed()
  };
  let (answer, took) = tokio::join!(open.get("/slow"), stop);
  assert_eq!(answer.expect("the answer").status, 200);
  assert!(took < Duration::from_secs(5), "it took {took:?}");
  assert!(idle.get("/").await.is_err(), "it still answers");
}

#[tokio::test]
async fn a_head_has_a_limit() {
  let files = Files::new("head");
  let (_gateway, address) = files.gateway("", "", "").await;
  let client = files.client();
  let mut open = client.open(address).await.expect("a connection");
  // Our own client keeps to the limit that the gateway names.
  let with = |length: usize| head(&[&PLAIN[..], &[("x-long", &"a".repeat(length))]].concat());
  let answer = raw(&open, &with(20_000)).await.expect("an answer");
  assert!(answer.windows(6).any(|part| part == b"x-long"));
  let answer = raw(&open, &with(70_000)).await.expect("an answer");
  let answer = String::from_utf8_lossy(&answer).into_owned();
  // The status is a number, or packed in 5 bits for each digit.
  assert!(answer.len() < 30 && !answer.contains("x-long"), "{answer}");
  let error = raw(&open, &with(400_000)).await.expect_err("a refusal");
  assert!(!error.contains("connection lost"), "{error}");
  assert_eq!(open.get("/").await.expect("an answer").status, 200);
}

/// A variable-length number of QUIC, always with four bytes.
fn number(number: usize) -> [u8; 4] {
  (u32::try_from(number).expect("small") | 0x8000_0000).to_be_bytes()
}

fn frame(kind: u8, content: &[u8]) -> Vec<u8> {
  [&[kind], number(content.len()).as_slice(), content].concat()
}

/// A head without any compression.
fn head(fields: &[(&str, &str)]) -> Vec<u8> {
  let mut content = vec![0, 0];
  let mut put = |first: u8, bits: u32, text: &str| {
    let most = (1_usize << bits) - 1;
    let length = text.len();
    if length < most {
      content.push(first | u8::try_from(length).expect("small"));
    } else {
      content.push(first | u8::try_from(most).expect("small"));
      let mut rest = length - most;
      while rest >= 128 {
        content.push(u8::try_from(rest % 128 + 128).expect("small"));
        rest /= 128;
      }
      content.push(u8::try_from(rest).expect("small"));
    }
    content.extend_from_slice(text.as_bytes());
  };
  for (name, value) in fields {
    put(0b0010_0000, 3, name);
    put(0, 7, value);
  }
  frame(1, &content)
}

const PLAIN: [(&str, &str); 4] = [
  (":method", "POST"),
  (":scheme", "https"),
  (":authority", "shop.test"),
  (":path", "/"),
];

/// Sends bytes as a request, and returns the whole answer or the error of the stream.
async fn raw(open: &Open, bytes: &[u8]) -> Result<Vec<u8>, String> {
  let (mut send, mut receive) = open.quic.open_bi().await.map_err(|e| e.to_string())?;
  // An early answer may stop it.
  let _ = send.write_all(bytes).await;
  let _ = send.finish();
  let answer = timeout(SOON, receive.read_to_end(1_000_000)).await;
  answer
    .expect("an answer in time")
    .map_err(|error| error.to_string())
}

#[tokio::test]
async fn a_malformed_request_ends_alone() {
  let files = Files::new("malformed");
  let (_gateway, address) = files.gateway("", "", "").await;
  let client = files.client();
  let mut open = client.open(address).await.expect("a connection");
  let with = |more: &[(&str, &str)]| head(&[&PLAIN, more].concat());
  let good = [with(&[("content-length", "3")]), frame(0, b"abc")].concat();
  let answer = raw(&open, &good).await.expect("an answer");
  assert!(answer.windows(8).any(|part| part == b"bytes: 3"));

  let short = [with(&[("content-length", "4")]), frame(0, b"abc")].concat();
  let long = [with(&[("content-length", "2")]), frame(0, b"abc")].concat();
  for (what, bytes) in [
    ("a body that is too short", short),
    ("a body that is too long", long),
    ("a chunked body", with(&[("transfer-encoding", "chunked")])),
    ("a header of HTTP/1", with(&[("connection", "close")])),
    ("capitals", with(&[("X-Big", "1")])),
    ("no path", head(&PLAIN[..3])),
    ("two hosts", with(&[("host", "other.test")])),
    ("nothing", Vec::new()),
  ] {
    match raw(&open, &bytes).await {
      Err(error) => assert!(!error.contains("connection lost"), "{what}: {error}"),
      // A backend that is told too much or too little never gives a good answer.
      Ok(answer) => assert!(
        !answer.windows(5).any(|part| part == b"bytes"),
        "{what} got through: {:?}",
        String::from_utf8_lossy(&answer)
      ),
    }
    assert_eq!(open.get("/").await.expect(what).status, 200);
  }
}

#[tokio::test]
async fn frames_in_the_wrong_place_end_the_connection() {
  let files = Files::new("frames");
  let (_gateway, address) = files.gateway("", "", "").await;
  let client = files.client();
  for (what, bytes) in [
    ("a body without a head", frame(0, b"abc")),
    ("settings in a request", frame(4, &[])),
    ("a head cut in the middle", head(&PLAIN)[..9].to_vec()),
    ("a head of noise", frame(1, &[0xff; 40])),
  ] {
    let open = client.open(address).await.expect("a connection");
    assert!(raw(&open, &bytes).await.is_err(), "{what} got through");
    let mut next = client.open(address).await.expect("a connection");
    assert_eq!(next.get("/").await.expect(what).status, 200);
  }
}

#[tokio::test]
async fn noise_on_the_port_harms_nobody() {
  let files = Files::new("noise");
  let (_gateway, address) = files.gateway("", "", "").await;
  let client = files.client();
  let mut open = client.open(address).await.expect("a connection");
  let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
  for round in 0..2000_usize {
    let length = [0, 1, 20, 1200][round % 4];
    let mut bytes: Vec<u8> = (0..length)
      .map(|at| u8::try_from((at * 31 + round * 7) % 256).expect("a byte"))
      .collect();
    if let Some(start) = bytes.first_chunk_mut::<5>().filter(|_| round % 8 > 3) {
      // The start of a handshake with version 1.
      *start = [0xc3, 0, 0, 0, 1];
    }
    socket.send_to(&bytes, address).await.expect("sent");
  }
  assert_eq!(open.get("/").await.expect("an answer").status, 200);
  client.open(address).await.expect("a connection");
}

#[tokio::test]
async fn a_debug_folder_gets_a_file_for_each_connection() {
  let files = Files::new("traces");
  let more = "[quic]\ndebug_folder = \"DIR/traces\"";
  let (gateway, address) = files.gateway(more, "", "").await;
  let mut open = files.client().open(address).await.expect("a connection");
  open.get("/").await.expect("an answer");
  drop(open);
  gateway.stop().await;
  sleep(Duration::from_millis(300)).await;
  let all: Vec<_> = fs::read_dir(files.0.join("traces"))
    .expect("a folder")
    .collect();
  assert_eq!(all.len(), 1);
  let text = fs::read_to_string(all[0].as_ref().expect("a file").path()).expect("text");
  assert!(text.contains("qlog_version") && text.contains("packet_sent"));
}

/// A port that nobody has, neither with TCP nor with UDP.
async fn free_for_both() -> SocketAddr {
  loop {
    let free = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = free.local_addr().expect("an address");
    if std::net::UdpSocket::bind(address).is_ok() {
      return address;
    }
  }
}

#[tokio::test]
async fn calls_share_the_port_over_udp_and_over_tls() {
  let files = Files::new("calls");
  let address = free_for_both().await;
  let more = format!(
    "[[webrtc]]\nname = \"calls\"\nlisten = \"{address}\"\n\
     relay = {{ listen = \"{address}\", urls = \"turns:shop.test?transport=tcp\" }}"
  );
  let pool = format!("servers = [\"{}\"]", backend().await);
  let text = files.config(address, &pool, &more, "", "");
  let gateway = Gateway::start(Config::parse(&text).expect("a config"));
  let gateway = gateway.await.expect("a gateway");
  assert_eq!(gateway.webrtc_addresses().await, [address]);

  // A question that nobody announced, among the packets of HTTP/3.
  let mut question = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
  question.resize(20, 7);
  let caller = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
  let mut open = files.client().open(address).await.expect("a connection");
  for _ in 0..3 {
    caller.send_to(&question, address).await.expect("sent");
    assert_eq!(open.get("/").await.expect("an answer").status, 200);
  }
  let dropped = || {
    let status = gateway.status().webrtc.remove(0);
    status.dropped.iter().map(|(_, count)| count).sum::<u64>()
  };
  let all = async {
    while dropped() < 3 {
      sleep(Duration::from_millis(10)).await;
    }
  };
  timeout(SOON, all).await.expect("the gateway saw them");

  // The first bytes in TLS tell a relay from HTTP.
  let mut tls = files.tls(false);
  tls.alpn_protocols.clear();
  let tls = TlsConnector::from(Arc::new(tls));
  let connect = async || {
    let stream = TcpStream::connect(address).await.expect("a connection");
    let host = "shop.test".try_into().expect("a host");
    tls.connect(host, stream).await.expect("TLS")
  };
  let mut relay = connect().await;
  question[1] = 3;
  relay.write_all(&question).await.expect("sent");
  let mut answer = [0; 2];
  let read = timeout(SOON, relay.read_exact(&mut answer)).await;
  read.expect("in time").expect("an answer");
  assert_eq!(answer, [1, 0x13], "it wants a password");
  let mut web = connect().await;
  let request = b"GET / HTTP/1.1\r\nhost: shop.test\r\n\r\n";
  web.write_all(request).await.expect("sent");
  let mut answer = [0; 12];
  let read = timeout(SOON, web.read_exact(&mut answer)).await;
  read.expect("in time").expect("an answer");
  assert_eq!(&answer, b"HTTP/1.1 200");
}
