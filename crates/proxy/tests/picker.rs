//! A pool whose servers are chosen by an endpoint picker, through a whole gateway.
#![cfg(test)]

mod tests {
  use std::net::SocketAddr;
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::{sleep, timeout};

  /// Says its own address, the header `x-picked` and the body.
  async fn server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
          let mut got = Vec::new();
          while !["question", "answer me"]
            .iter()
            .any(|end| got.ends_with(end.as_bytes()))
          {
            if stream.read_buf(&mut got).await.unwrap_or(0) == 0 {
              return;
            }
          }
          let got = String::from_utf8_lossy(&got).into_owned();
          let picked = got
            .lines()
            .any(|line| line.eq_ignore_ascii_case("x-picked: yes"));
          let body = got.split_once("\r\n\r\n").map_or("", |(_, body)| body);
          let body = format!("{address} {picked} {body}");
          let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
          let _ = stream.write_all((head + &body).as_bytes()).await;
        });
      }
    });
    address
  }

  fn field(number: u8, inside: &[u8]) -> Vec<u8> {
    let length = u8::try_from(inside.len()).expect("less than 256");
    let mut out = vec![number << 3 | 2];
    if length >= 0x80 {
      out.push(length);
      out.push(1);
    } else {
      out.push(length);
    }
    out.extend(inside);
    out
  }

  fn framed(message: &[u8]) -> Vec<u8> {
    let length = u32::try_from(message.len()).expect("short");
    [&[0][..], &length.to_be_bytes(), message].concat()
  }

  fn header(name: &str, value: &str) -> Vec<u8> {
    let header = [field(1, name.as_bytes()), field(3, value.as_bytes())].concat();
    field(1, &field(1, &header))
  }

  /// Picks what the header `x-want` of the request says, or refuses without it.
  async fn picker(heard: Arc<Mutex<Vec<u8>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((stream, _)) = listener.accept().await {
        let heard = Arc::clone(&heard);
        tokio::spawn(async move {
          let mut connection = h2::server::handshake(stream).await.expect("HTTP/2");
          while let Some(Ok((request, mut respond))) = connection.accept().await {
            let heard = Arc::clone(&heard);
            tokio::spawn(async move {
              assert_eq!(
                request.uri().path(),
                "/envoy.service.ext_proc.v3.ExternalProcessor/Process"
              );
              let mut body = request.into_body();
              let mut got = Vec::new();
              while !got.ends_with(b"question\x10\x01") {
                let Some(Ok(data)) = body.data().await else {
                  return;
                };
                got.extend_from_slice(&data);
              }
              let text = String::from_utf8_lossy(&got).into_owned();
              let want = text.split_once("x-want\u{1a}").map(|(_, rest)| rest);
              let want = want.and_then(|rest| rest.get(1..)?.split_once('|'));
              let answer = http::Response::builder().header("content-type", "application/grpc");
              let answer = answer.body(()).expect("an answer");
              let mut send = respond.send_response(answer, false).expect("sent");
              let Some((want, _)) = want else {
                let refusal = [field(1, &[8, 0xad, 3]), field(3, b"nobody")].concat();
                let message = framed(&field(7, &refusal));
                send.send_data(message.into(), true).expect("sent");
                return;
              };
              let changes = [
                header("x-gateway-destination-endpoint", want),
                header("x-picked", "yes"),
                header("content-length", "1"),
              ];
              let head = field(1, &field(1, &field(2, &changes.concat())));
              let new = [field(1, b"answer me"), vec![0x10, 1]].concat();
              let new = field(3, &field(1, &field(3, &field(3, &new))));
              let both = [framed(&head), framed(&new)].concat();
              send.send_data(both.into(), false).expect("sent");
              while let Some(Ok(data)) = body.data().await {
                let _ = body.flow_control().release_capacity(data.len());
                heard.lock().expect("no panic").extend_from_slice(&data);
              }
              let _ = send.send_data(bytes::Bytes::new(), true);
            });
          }
        });
      }
    });
    address
  }

  struct Setup {
    address: SocketAddr,
    gateway: Arc<Gateway>,
  }

  async fn setup(servers: &[SocketAddr], picker: SocketAddr, is_open: bool) -> Setup {
    let servers: Vec<_> = servers.iter().map(|one| format!("\"{one}\"")).collect();
    let text = format!(
      r#"
      [[pools]]
      name = "models"
      servers = [{}]
      picker = {{ pool = "picker", open = {is_open}, timeout_seconds = 2, largest_request_bytes = 100 }}
      [[pools]]
      name = "picker"
      servers = ["{picker}"]
      http2 = true
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      routes = [{{ path = "/", pool = "models" }}]
      "#,
      servers.join(", ")
    );
    let config = Config::parse(&text).expect("a config");
    let gateway = Gateway::start(config).await.expect("a gateway");
    let addresses = gateway.addresses().await;
    let address = *addresses.first().expect("an address");
    Setup { address, gateway }
  }

  impl Setup {
    async fn ask(&self, headers: &str) -> String {
      let request = format!(
        "POST /a HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{headers}Content-Length: 8\r\n\r\nquestion"
      );
      let mut stream = TcpStream::connect(self.address).await.expect("connected");
      stream.write_all(request.as_bytes()).await.expect("sent");
      let mut answer = String::new();
      let read = stream.read_to_string(&mut answer);
      timeout(Duration::from_secs(20), read)
        .await
        .expect("in time")
        .expect("text");
      answer
    }
  }

  async fn nobody() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    listener.local_addr().expect("an address")
  }

  #[tokio::test]
  async fn the_picker_chooses_and_learns_who_answered() {
    let heard = Arc::new(Mutex::new(Vec::new()));
    let (one, two, gone) = (server().await, server().await, nobody().await);
    let all = setup(&[one, two, gone], picker(Arc::clone(&heard)).await, false).await;
    for server in [one, two, one, one, two] {
      let answer = all.ask(&format!("X-Want: {server}|\r\n")).await;
      let wanted = format!("{server} true answer me");
      assert!(answer.ends_with(&wanted), "{answer}");
    }
    let is_told = || {
      let heard = heard.lock().expect("no panic");
      let heard = String::from_utf8_lossy(&heard).into_owned();
      heard.contains("x-gateway-destination-endpoint-served")
        && heard.contains(&two.to_string())
        && heard.contains("true answer me")
    };
    for _ in 0..100 {
      if is_told() {
        break;
      }
      sleep(Duration::from_millis(20)).await;
    }
    assert!(is_told());
    // The next one of its list, when nobody is at the first.
    let answer = all.ask(&format!("X-Want: {gone},{two}|\r\n")).await;
    assert!(
      answer.ends_with(&format!("{two} true answer me")),
      "{answer}"
    );
    let answer = all.ask("").await;
    assert!(
      answer.starts_with("HTTP/1.1 429") && answer.ends_with("nobody"),
      "{answer}"
    );
    all.gateway.stop().await;
  }

  #[tokio::test]
  async fn a_picker_that_fails_stops_requests_or_not() {
    let (one, other) = (server().await, server().await);
    // It is asked, and names somebody who isn't in the pool.
    let picker = picker(Arc::default()).await;
    let want = format!("X-Want: {other}|\r\n");
    let closed = setup(&[one], picker, false).await;
    assert!(closed.ask(&want).await.starts_with("HTTP/1.1 503"));
    let closed = setup(&[one], nobody().await, false).await;
    assert!(closed.ask(&want).await.starts_with("HTTP/1.1 503"));
    let open = setup(&[one], nobody().await, true).await;
    let headers = "X-Gateway-Destination-Endpoint: 10.0.0.1:1\r\n";
    let answer = open.ask(headers).await;
    assert!(
      answer.ends_with(&format!("{one} false question")),
      "{answer}"
    );
  }
}
