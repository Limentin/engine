//! Forward proxies for clients with HTTP/3.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use h3::ext::Protocol;
use http::{Request, StatusCode};
use limentin_config::Config;
use limentin_proxy::Gateway;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

use super::tools::*;

async fn proxy(files: &Files, port: u16) -> (Arc<Gateway>, SocketAddr) {
  let text = format!(
    r#"
    [[certificates]]
    name = "shop"
    certificate = "DIR/shop.pem"
    key = "DIR/shop.key"
    [[listeners]]
    address = "127.0.0.1:0"
    tls = {{ certificates = ["shop"] }}
    [[forward_proxies]]
    name = "out"
    listen = "127.0.0.1:0"
    clients = ["127.0.0.1"]
    [[forward_proxies.allow]]
    to = "localhost"
    ports = [{port}]
    private = ["127.0.0.0/8"]
    udp = true
    "#
  );
  let text = text.replace("DIR", &files.0.display().to_string());
  let gateway = Gateway::start(Config::parse(&text).expect("a config"));
  let gateway = gateway.await.expect("a gateway");
  let address = gateway.addresses().await[0];
  (gateway, address)
}

fn connect(to: &str) -> Request<()> {
  let request = Request::connect(to).body(());
  request.expect("a request")
}

fn connect_udp(port: u16) -> Request<()> {
  let mut request = connect(&format!(
    "https://shop.test/.well-known/masque/udp/localhost/{port}/"
  ));
  request.extensions_mut().insert(Protocol::CONNECT_UDP);
  request
}

#[tokio::test]
async fn a_tunnel_goes_through_http3() {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
  let port = listener.local_addr().expect("an address").port();
  tokio::spawn(async move {
    while let Ok((mut stream, _)) = listener.accept().await {
      let (mut read, mut write) = stream.split();
      let _ = tokio::io::copy(&mut read, &mut write).await;
      let _ = write.shutdown().await;
    }
  });
  let files = Files::new("tunnel");
  let (_gateway, address) = proxy(&files, port).await;
  let mut open = files.client().open(address).await.expect("a connection");
  let request = connect(&format!("localhost:{port}"));
  let sent = open.send(request, &[Bytes::from("hello")], None).await;
  let answer = sent.expect("an answer");
  assert_eq!(answer.status, StatusCode::OK);
  assert_eq!(answer.text(), "hello");
  let refused = open.send(connect("example.com:443"), &[], None).await;
  let refused = refused.expect("an answer");
  assert_eq!(refused.status, StatusCode::FORBIDDEN);
  assert_eq!(
    refused.headers["proxy-status"],
    "limentin; error=http_request_denied"
  );
}

async fn udp_echo() -> u16 {
  let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a port");
  let port = socket.local_addr().expect("an address").port();
  tokio::spawn(async move {
    let mut packet = [0; 2048];
    while let Ok((count, from)) = socket.recv_from(&mut packet).await {
      let _ = socket.send_to(&packet[..count], from).await;
    }
  });
  port
}

/// A client that says it understands datagrams, or not.
async fn open(files: &Files, address: SocketAddr, datagrams: bool) -> Open {
  let client = files.client();
  let connecting = client.endpoint.connect(address, "shop.test");
  let quic = connecting
    .expect("a connection")
    .await
    .expect("a handshake");
  let connection = h3_quinn::Connection::new(quic.clone());
  let mut builder = h3::client::builder();
  builder
    .enable_datagram(datagrams)
    .enable_extended_connect(true);
  let built = builder.build(connection);
  let (mut driver, http) = built.await.expect("HTTP/3");
  tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
  Open { quic, http }
}

#[tokio::test]
async fn udp_goes_through_datagrams_of_http3() {
  let port = udp_echo().await;
  let files = Files::new("udp-tunnel");
  let (gateway, address) = proxy(&files, port).await;
  let mut open = open(&files, address, true).await;
  let mut first = open
    .http
    .send_request(connect_udp(port))
    .await
    .expect("sent");
  let head = first.recv_response().await.expect("an answer");
  assert_eq!(head.status(), StatusCode::OK);
  assert_eq!(head.headers()["capsule-protocol"], "?1");
  let mut second = open
    .http
    .send_request(connect_udp(port))
    .await
    .expect("sent");
  assert_eq!(
    second.recv_response().await.expect("an answer").status(),
    StatusCode::OK
  );
  // The number of the stream, the kind of datagram and what is in it. Two tunnels stay apart, and
  // other kinds go nowhere.
  for sent in [
    b"\x00\x05no".as_slice(),
    b"\x01\x00two",
    b"\x00\x00one",
    b"\x00\x00",
  ] {
    open.quic.send_datagram(sent.into()).expect("sent");
    if sent[1] == 0 {
      let back = timeout(SOON, open.quic.read_datagram()).await;
      assert_eq!(&back.expect("in time").expect("a datagram")[..], sent);
    }
  }
  first.finish().await.expect("an end");
  assert!(first.recv_data().await.expect("an end").is_none());
  let status = gateway.status().forward_proxies.remove(0);
  assert_eq!((status.active, status.connections), (1, 2));
}

#[tokio::test]
async fn udp_also_goes_in_capsules_over_http3() {
  let port = udp_echo().await;
  let files = Files::new("udp-capsules");
  let (_gateway, address) = proxy(&files, port).await;
  let mut open = open(&files, address, false).await;
  let mut tunnel = open
    .http
    .send_request(connect_udp(port))
    .await
    .expect("sent");
  assert_eq!(
    tunnel.recv_response().await.expect("an answer").status(),
    StatusCode::OK
  );
  let capsule = b"\x00\x06\x00hello";
  tunnel
    .send_data(capsule.as_slice().into())
    .await
    .expect("sent");
  let back = timeout(SOON, tunnel.recv_data()).await.expect("in time");
  let mut back = back.expect("no error").expect("data");
  assert_eq!(&back.copy_to_bytes(back.remaining())[..], capsule);
}
