//! Requests and answers that two programs could read in two ways. Whatever the gateway makes of
//! them, a server must only get what every program reads in the same way, and no client the answer
//! to a request that it didn't send. New tricks of others belong in these lists.
#![cfg(test)]

mod tests {
  use std::net::SocketAddr;
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::timeout;

  /// Only the long way reads a list here. See `lane.rs`.
  const WAYS: [&str; 2] = ["Connection: close\r\n", "Connection: x-nothing, close\r\n"];
  const SMUGGLED: &str = "GET /smuggled HTTP/1.1\r\nHost: a.com\r\n\r\n";
  const EVIL: &str = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil";

  /// Takes the first request out of the bytes, as the strictest of all servers. `Ok(None)`: the
  /// rest isn't there yet.
  fn take(bytes: &mut Vec<u8>) -> Result<Option<String>, String> {
    let text: String = bytes.iter().copied().map(char::from).collect();
    let Some((head, rest)) = text.split_once("\r\n\r\n") else {
      return Ok(None);
    };
    let mut lines = head.split("\r\n");
    let first: Vec<&str> = lines.next().unwrap_or("").split(' ').collect();
    let [_, target, "HTTP/1.1"] = first[..] else {
      return Err(format!("the first line has other parts: {first:?}"));
    };
    let (mut length, mut is_chunked) = (None, false);
    for line in lines {
      let (name, value) = line.split_once(':').ok_or(format!("no header: {line:?}"))?;
      let is_good = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.!#$%&'*+^`|~".contains(&byte);
      if name.is_empty() || !name.bytes().all(is_good) {
        return Err(format!("no name of a header: {line:?}"));
      }
      if value.contains(|letter: char| letter.is_ascii_control() && letter != '\t') {
        return Err(format!("no value of a header: {line:?}"));
      }
      let value = value.trim_matches([' ', '\t']);
      match name.to_ascii_lowercase().as_str() {
        "content-length" => {
          let is_number = !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit());
          let new: Option<usize> = value.parse().ok().filter(|_| is_number);
          if new.is_none() || length.replace(new.unwrap_or(0)).is_some() {
            return Err(format!("no length: {head:?}"));
          }
        }
        "transfer-encoding" if value == "chunked" && !is_chunked => is_chunked = true,
        "transfer-encoding" => return Err(format!("no encoding: {head:?}")),
        // Some programs take an underscore for a hyphen.
        "transfer_encoding" | "content_length" => return Err(format!("two names: {line:?}")),
        "upgrade" | "http2-settings" => return Err(format!("it wants to change: {line:?}")),
        _ => {}
      }
    }
    if is_chunked && length.is_some() {
      return Err(format!("two lengths: {head:?}"));
    }
    let mut used = head.len() + 4 + length.unwrap_or(0);
    if is_chunked {
      let mut left = rest;
      loop {
        let Some((size, after)) = left.split_once("\r\n") else {
          return Ok(None);
        };
        let count = usize::from_str_radix(size, 16);
        let is_plain = size.bytes().all(|byte| byte.is_ascii_hexdigit());
        let count = count.ok().filter(|_| is_plain);
        let count = count.ok_or(format!("no size of a chunk: {size:?}"))?;
        let Some((_, after)) = after.split_at_checked(count) else {
          return Ok(None);
        };
        let Some(after) = after.strip_prefix("\r\n") else {
          let is_short = after.len() < 2;
          return if is_short {
            Ok(None)
          } else {
            Err("a chunk is longer".to_owned())
          };
        };
        left = after;
        if count == 0 {
          break;
        }
      }
      used = text.chars().count() - left.chars().count();
    }
    if bytes.len() < used {
      return Ok(None);
    }
    bytes.drain(..used);
    Ok(Some(target.to_owned()))
  }

  fn answer(path: &str) -> String {
    match path {
      "/two" => format!("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok{EVIL}"),
      "/two-chunked" => {
        format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n{EVIL}")
      }
      "/nothing" => format!("HTTP/1.1 204 No Content\r\n\r\n{EVIL}"),
      "/same" => format!("HTTP/1.1 304 Not Modified\r\nContent-Length: 45\r\n\r\n{EVIL}"),
      "/head" => format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{EVIL}",
        EVIL.len()
      ),
      "/both" => format!(
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n{EVIL}"
      ),
      "/lengths" => {
        format!("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 45\r\n\r\n{EVIL}")
      }
      "/odd" => format!("HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n{EVIL}"),
      "/early" => format!("HTTP/1.1 100 Continue\r\nContent-Length: 45\r\n\r\n{EVIL}{EVIL}"),
      _ => "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_owned(),
    }
  }

  #[derive(Clone, Default)]
  struct Seen(Arc<Mutex<Vec<Result<String, String>>>>);

  impl Seen {
    fn add(&self, one: Result<String, String>) {
      self.0.lock().expect("a lock").push(one);
    }

    fn take(&self) -> Vec<Result<String, String>> {
      std::mem::take(&mut self.0.lock().expect("a lock"))
    }
  }

  async fn talk(mut stream: TcpStream, seen: Seen) {
    let (mut bytes, mut buffer) = (Vec::new(), [0; 65_536]);
    loop {
      match take(&mut bytes) {
        Ok(Some(path)) => {
          let answer = answer(&path);
          seen.add(Ok(path));
          if stream.write_all(answer.as_bytes()).await.is_err() {
            return;
          }
          continue;
        }
        Ok(None) => {}
        Err(why) => return seen.add(Err(why)),
      }
      match stream.read(&mut buffer).await {
        Ok(0) | Err(_) => return,
        Ok(count) => bytes.extend_from_slice(&buffer[..count]),
      }
    }
  }

  async fn setup() -> (Arc<Gateway>, SocketAddr, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let backend = listener.local_addr().expect("an address");
    let seen = Seen::default();
    let sees = seen.clone();
    tokio::spawn(async move {
      while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(talk(stream, sees.clone()));
      }
    });
    let text = format!(
      r#"
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      hosts = ["a.com"]
      routes = [{{ path = "/", pool = "main" }}]

      [[pools]]
      name = "main"
      servers = ["{backend}"]
      passive = {{ failures = 0 }}
      "#
    );
    let gateway = Gateway::start(Config::parse(&text).expect("a config")).await;
    let gateway = gateway.expect("a gateway");
    let address = gateway.addresses().await[0];
    (gateway, address, seen)
  }

  async fn send(address: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(address).await.expect("connected");
    // It may hang up before it has all.
    let _ = stream.write_all(request.as_bytes()).await;
    let mut got = Vec::new();
    let read = timeout(Duration::from_secs(5), stream.read_to_end(&mut got)).await;
    assert!(read.is_ok(), "no end after {request:?}");
    String::from_utf8_lossy(&got).into_owned()
  }

  /// Headers with a body that is a request. Read in the right way, it is never one of its own.
  fn requests() -> Vec<(String, String)> {
    let length = SMUGGLED.len();
    let mut all = Vec::new();
    let ended = format!("0\r\n\r\n{SMUGGLED}");
    let whole = ended.len();
    for encoding in [
      "Transfer-Encoding: chunked",
      "Transfer-Encoding:chunked",
      "transfer-encoding: CHUNKED",
      "Transfer-Encoding:\tchunked",
      "Transfer-Encoding: \u{b}chunked",
      "Transfer-Encoding: \u{c}chunked",
      "Transfer-Encoding: chunked\0",
      "Transfer-Encoding: \u{a0}chunked",
      "Transfer-Encoding: \"chunked\"",
      "Transfer-Encoding: 'chunked'",
      "Transfer-Encoding: chunked;q=1",
      "Transfer-Encoding: xchunked",
      "Transfer-Encoding: chunked, identity",
      "Transfer-Encoding: identity, chunked",
      "Transfer-Encoding: identity",
      "Transfer-Encoding: ,chunked",
      "Transfer-Encoding: chunked,",
      "Transfer-Encoding: gzip, chunked",
      "Transfer-Encoding: chunked, chunked",
      "Transfer-Encoding:",
      "Transfer-Encoding : chunked",
      "Transfer-Encoding\t: chunked",
      "Transfer-Encoding\u{b}: chunked",
      "Transfer-Encoding chunked",
      " Transfer-Encoding: chunked",
      "\0Transfer-Encoding: chunked",
      "X: y\r\n Transfer-Encoding: chunked",
      "X: y\nTransfer-Encoding: chunked",
      "X: y\rTransfer-Encoding: chunked",
      "Transfer_Encoding: chunked",
      "Transfer-Encoding: chunked\r\nTransfer-Encoding: x",
      "Transfer-Encoding: x\r\nTransfer-Encoding: chunked",
      "Transfer-Encoding: chunk\r\n ed",
      "Transfer-Encoding:\r\n chunked",
      "Connection: transfer-encoding\r\nTransfer-Encoding: chunked",
    ] {
      all.push((
        format!("Content-Length: {whole}\r\n{encoding}\r\n"),
        ended.clone(),
      ));
      all.push((
        format!("{encoding}\r\nContent-Length: {whole}\r\n"),
        ended.clone(),
      ));
    }
    for said in [
      format!("Content-Length: +{length}"),
      format!("Content-Length: -{length}"),
      format!("Content-Length: {length:#x}"),
      format!("Content-Length: {length},{length}"),
      format!("Content-Length: {length}, 0"),
      format!("Content-Length: 0, {length}"),
      format!("Content-Length: {length}\r\nContent-Length: 0"),
      format!("Content-Length: 0\r\nContent-Length: {length}"),
      format!("Content-Length: {length}\r\nContent-Length: {length}"),
      format!("Content-Length: {length}.0"),
      format!("Content-Length: {length};"),
      format!("Content-Length: {length} 0"),
      format!("Content-Length: 0{length}"),
      format!("Content-Length: \u{b}{length}"),
      format!("Content-Length : {length}"),
      format!("Content-Length: \"{length}\""),
      format!("Content-Length:\r\n {length}"),
      format!("Content-Length: {length}\r\nContent_Length: 0"),
      format!("Content_Length: 0\r\nContent-Length: {length}"),
      format!("Content-Length: {}", (1_u128 << 64) + length as u128),
      format!("Connection: content-length\r\nContent-Length: {length}"),
      format!("Connection: close, Content-Length, host\r\nContent-Length: {length}"),
      format!("Expect: 100-continue\r\nContent-Length: {length}"),
      format!("Expect: x\r\nContent-Length: {length}"),
      format!("Upgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nContent-Length: {length}"),
      format!(
        "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\
         Content-Length: {length}"
      ),
    ] {
      all.push((format!("{said}\r\n"), SMUGGLED.to_owned()));
    }
    let chunked = "Transfer-Encoding: chunked\r\n";
    let end = "\r\n0\r\n\r\n";
    for body in [
      format!("{length:x}\r\n{SMUGGLED}{end}"),
      format!("{length:x}\n{SMUGGLED}{end}"),
      format!("{length:x}\r{SMUGGLED}{end}"),
      format!("{length:x}\r\r\n{SMUGGLED}{end}"),
      format!("{length:x} \r\n{SMUGGLED}{end}"),
      format!(" {length:x}\r\n{SMUGGLED}{end}"),
      format!("+{length:x}\r\n{SMUGGLED}{end}"),
      format!("{length:#x}\r\n{SMUGGLED}{end}"),
      format!("{length:x};\r\n{SMUGGLED}{end}"),
      format!("{length:x};a=\"\r\n{SMUGGLED}{end}"),
      format!("{length:x};a\n{SMUGGLED}{end}"),
      format!("{length:x};a\r{SMUGGLED}{end}"),
      format!("{length:x}\0\r\n{SMUGGLED}{end}"),
      format!("{length:x}_\r\n{SMUGGLED}{end}"),
      format!("1{length:016x}\r\n{SMUGGLED}{end}"),
      format!("{length:x}\r\n{SMUGGLED}0\r\n\r\n"),
      format!("{length:x}\r\n{SMUGGLED}\n0\r\n\r\n"),
      format!("{length:x}\r\n{SMUGGLED}xx0\r\n\r\n"),
      format!("-1\r\n{SMUGGLED}{end}"),
      format!("\r\n{SMUGGLED}{end}"),
      format!("0\r\nContent-Length: 5\r\nX : y\r\n{SMUGGLED}"),
    ] {
      all.push((chunked.to_owned(), body.clone()));
      all.push((format!("Connection: transfer-encoding\r\n{chunked}"), body));
    }
    all
  }

  #[tokio::test]
  async fn a_server_only_gets_what_everybody_reads_in_the_same_way() {
    let (_gateway, address, seen) = setup().await;
    let mut wrong = Vec::new();
    for (headers, body) in requests() {
      for way in WAYS {
        for (method, version) in [("POST", "1.1"), ("GET", "1.1"), ("POST", "1.0")] {
          let text =
            format!("{method} /first HTTP/{version}\r\nHost: a.com\r\n{way}{headers}\r\n{body}");
          let _ = send(address, &text).await;
          for got in seen.take() {
            if got.as_deref() != Ok("/first") {
              wrong.push(format!("{got:?} after {text:?}"));
            }
          }
        }
      }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
  }

  #[tokio::test]
  async fn a_first_line_has_one_meaning() {
    let (_gateway, address, seen) = setup().await;
    for first in [
      "GET /first HTTP/1.1 HTTP/1.1",
      "GET  /first HTTP/1.1",
      "GET /first  HTTP/1.1",
      "GET\t/first HTTP/1.1",
      "GET /first\u{b}HTTP/1.1",
      "GET /first\r HTTP/1.1",
      "GET /first HTTP/1.1\r",
      "GET /first HTTP/1.2",
      "GET /first HTTP/2.0",
      "GET /first HTTP/01.1",
      "GET /first http/1.1",
      "GET /first",
      "GET /first\0 HTTP/1.1",
      "GET /first?a b HTTP/1.1",
      "GET first HTTP/1.1",
      "GET http://b.com/first HTTP/1.1",
      "GET http://a.com@b.com/first HTTP/1.1",
      "G\0T /first HTTP/1.1",
      " GET /first HTTP/1.1",
      "PRI * HTTP/2.0",
    ] {
      for way in WAYS {
        let text = format!("{first}\r\nHost: a.com\r\n{way}\r\n");
        let got = send(address, &text).await;
        let is_refused = !got.starts_with("HTTP/1.1 2");
        for one in seen.take() {
          let path = one.unwrap_or_else(|why| panic!("{why} after {text:?}"));
          assert!(
            path.starts_with('/') && !path.contains('#'),
            "{path} after {text:?}"
          );
        }
        assert!(
          is_refused || first.contains("http://"),
          "{got} after {text:?}"
        );
      }
    }
  }

  #[tokio::test]
  async fn a_host_has_one_meaning() {
    let (_gateway, address, seen) = setup().await;
    for hosts in [
      "Host: a.com\r\nHost: b.com\r\n",
      "Host: a.com\r\nhost: a.com\r\n",
      "Host: a.com\r\nHost : b.com\r\n",
      "Host: a.com, b.com\r\n",
      "Host: a.com b.com\r\n",
      "Host: a.com/b\r\n",
      "Host: x@a.com\r\n",
      "Host: a.com:80:81\r\n",
      "Host: a.com:x\r\n",
      "Host: a.com\t.b.com\r\n",
      " Host: a.com\r\n",
      "",
    ] {
      for way in WAYS {
        let text = format!("GET /first HTTP/1.1\r\n{hosts}{way}\r\n");
        let got = send(address, &text).await;
        assert!(!got.starts_with("HTTP/1.1 2"), "{got} after {text:?}");
        assert_eq!(seen.take(), [], "{text:?}");
      }
    }
  }

  #[tokio::test]
  async fn nobody_gets_the_answer_to_something_else() {
    let (_gateway, address, _) = setup().await;
    for (method, path) in [
      ("GET", "/two"),
      ("GET", "/two-chunked"),
      ("GET", "/nothing"),
      ("GET", "/same"),
      ("HEAD", "/head"),
      ("HEAD", "/two"),
      ("GET", "/both"),
      ("GET", "/lengths"),
      ("GET", "/odd"),
      ("GET", "/early"),
    ] {
      for way in WAYS {
        for next in WAYS {
          let text = format!("{method} {path} HTTP/1.1\r\nHost: a.com\r\n{way}\r\n");
          let first = send(address, &text).await;
          for _ in 0..3 {
            let text = format!("GET /next HTTP/1.1\r\nHost: a.com\r\n{next}\r\n");
            let got = send(address, &text).await;
            assert!(
              got.ends_with("\r\n\r\nhello"),
              "{path}: {got:?} after {first:?}"
            );
          }
        }
      }
    }
  }
}
