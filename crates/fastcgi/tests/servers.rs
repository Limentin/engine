//! Talks to small servers that behave well, badly or not at all.
#![cfg(test)]

mod tests {
  use std::io;
  use std::net::SocketAddr;
  use std::pin::Pin;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::task::{Context, Poll};
  use std::time::Duration;

  use bytes::Bytes;
  use http::uri::PathAndQuery;
  use http::{Method, Request, Response};
  use http_body::{Body, Frame};
  use http_body_util::{BodyExt, Empty, Full};
  use limentin_base::{Name, Place};
  use limentin_config::FastCgi;
  use limentin_fastcgi::{About, Answer, CallError, Clients, Connect, Connecting, Wire};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::timeout;

  const OUTPUT: u8 = 6;
  const TROUBLE: u8 = 7;
  const END: u8 = 3;
  const DONE: &[u8] = &[0; 8];

  struct Tcp;

  impl Connect for Tcp {
    fn connect(&self, place: Place) -> Connecting<'_> {
      Box::pin(async move {
        let address = place.ip().ok_or(io::ErrorKind::Unsupported)?;
        Ok(Box::new(TcpStream::connect(address).await?) as Box<dyn Wire>)
      })
    }
  }

  fn clients(keep: usize) -> Clients {
    let settings = FastCgi {
      folder: "/srv".to_owned(),
      real: None,
      script: None,
      index: "index.php".to_owned(),
      ending: ".php".to_owned(),
      any_path: false,
      params: Vec::new(),
      keep,
      unknown_length: 0,
    };
    let name = Name::try_from("php").expect("a name");
    Clients::new(name, Arc::new(settings), Box::new(Tcp))
  }

  fn about() -> About {
    About {
      client: ([203, 0, 113, 7], 1000).into(),
      local: ([192, 0, 2, 1], 80).into(),
      is_https: false,
      host: "shop.test".to_owned(),
      target: None,
      user: None,
      params: Vec::new(),
    }
  }

  /// One connection, as the server sees it.
  struct Visit(TcpStream);

  impl Visit {
    /// The next record: its kind and its content. Nothing when the gateway is gone.
    async fn read(&mut self) -> Option<(u8, Vec<u8>)> {
      let mut head = [0; 8];
      self.0.read_exact(&mut head).await.ok()?;
      let [_, kind, _, _, high, low, filling, _] = head;
      let length = usize::from(u16::from_be_bytes([high, low]));
      let mut content = vec![0; length + usize::from(filling)];
      self.0.read_exact(&mut content).await.ok()?;
      content.truncate(length);
      Some((kind, content))
    }

    /// All params and the whole body.
    async fn request(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
      let (mut params, mut body) = (Vec::new(), Vec::new());
      loop {
        match self.read().await? {
          (4, content) => params.extend(content),
          (5, content) if content.is_empty() => return Some((params, body)),
          (5, content) => body.extend(content),
          _ => {}
        }
      }
    }

    async fn write(&mut self, kind: u8, content: &[u8]) -> io::Result<()> {
      let length = u16::try_from(content.len()).expect("a short record");
      let [high, low] = length.to_be_bytes();
      let mut record = vec![1, kind, 0, 1, high, low, 0, 0];
      record.extend(content);
      self.0.write_all(&record).await
    }
  }

  /// A server that does the same with every connection. It counts them.
  async fn server<F>(serve: impl Fn(Visit) -> F + Send + 'static) -> (Place, Arc<AtomicUsize>)
  where
    F: Future<Output = ()> + Send + 'static,
  {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address: SocketAddr = listener.local_addr().expect("an address");
    let count = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&count);
    tokio::spawn(async move {
      while let Ok((stream, _)) = listener.accept().await {
        counted.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(serve(Visit(stream)));
      }
    });
    (address.into(), count)
  }

  async fn get(clients: &Clients, place: Place) -> Result<Response<Answer>, CallError> {
    let request = Request::new(Empty::<Bytes>::new());
    send(clients, place, request).await
  }

  async fn send<B>(
    clients: &Clients,
    place: Place,
    request: Request<B>,
  ) -> Result<Response<Answer>, CallError>
  where
    B: Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Send,
  {
    let path = PathAndQuery::from_static("/a.php?x=1");
    let about = about();
    let answer = clients.send(request, &path, &about, place);
    timeout(Duration::from_secs(20), answer)
      .await
      .expect("an end")
  }

  async fn text(answer: Response<Answer>) -> String {
    let whole = answer.into_body().collect().await.expect("a whole body");
    String::from_utf8(whole.to_bytes().to_vec()).expect("text")
  }

  /// A body that a client began and never goes on with.
  struct Silent;

  impl Body for Silent {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
      self: Pin<&mut Self>,
      _: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
      Poll::Pending
    }
  }

  #[tokio::test]
  async fn a_request_with_a_body_comes_back() {
    let (place, _) = server(|mut visit| async move {
      let (params, body) = visit.request().await.expect("a request");
      let params = String::from_utf8_lossy(&params).into_owned();
      assert!(params.contains("SCRIPT_FILENAME/srv/a.php"), "{params}");
      let head = b"Status: 201 Created\r\nX-A: b\r\n\r\n";
      let _ = visit.write(OUTPUT, head).await;
      let _ = visit.write(TROUBLE, b"PHP Warning: careful").await;
      for part in body.chunks(30_000) {
        let _ = visit.write(OUTPUT, part).await;
      }
      let _ = visit.write(END, DONE).await;
    })
    .await;
    let long = "0123456789".repeat(100_000);
    let request = Request::post("/")
      .body(Full::new(Bytes::from(long.clone())))
      .expect("a request");
    let answer = send(&clients(0), place, request).await.expect("an answer");
    assert_eq!(answer.status(), 201);
    assert_eq!(answer.headers().get("x-a").expect("a header"), "b");
    assert!(text(answer).await == long, "the body is another one");
  }

  #[tokio::test]
  async fn an_answer_arrives_while_the_script_still_works() {
    let (place, _) = server(|mut visit| async move {
      visit.request().await;
      let _ = visit.write(OUTPUT, b"A: b\r\n\r\nfirst").await;
      // It never ends.
      let _ = visit.read().await;
    })
    .await;
    let answer = get(&clients(0), place).await.expect("an answer");
    let mut body = answer.into_body();
    let first = timeout(Duration::from_secs(5), body.frame()).await;
    let first = first.expect("in time").expect("a piece").expect("good");
    assert_eq!(first.into_data().expect("data"), "first");
  }

  #[tokio::test]
  async fn a_server_may_answer_before_it_read_everything() {
    let (place, _) = server(|mut visit| async move {
      let _ = visit.read().await;
      let _ = visit.write(OUTPUT, b"Status: 413\r\n\r\ntoo long").await;
      let _ = visit.write(END, DONE).await;
      // What still comes has to be read, or the answer gets lost with the connection.
      while visit.read().await.is_some() {}
    })
    .await;
    let request = Request::post("/").body(Silent).expect("a request");
    let answer = send(&clients(0), place, request).await.expect("an answer");
    assert_eq!(answer.status(), 413);
    assert_eq!(text(answer).await, "too long");
  }

  #[tokio::test]
  async fn the_script_learns_that_nobody_waits_any_more() {
    let gone = Arc::new(tokio::sync::Notify::new());
    let told = Arc::clone(&gone);
    let (place, _) = server(move |mut visit| {
      let told = Arc::clone(&told);
      async move {
        visit.request().await;
        let _ = visit.write(OUTPUT, b"A: b\r\n\r\nfirst").await;
        while visit.read().await.is_some() {}
        told.notify_one();
      }
    })
    .await;
    let answer = get(&clients(5), place).await.expect("an answer");
    drop(answer);
    let gone = timeout(Duration::from_secs(5), gone.notified()).await;
    gone.expect("the connection ends");
  }

  #[tokio::test]
  async fn an_answer_that_breaks_off_is_not_a_whole_one() {
    let (place, _) = server(|mut visit| async move {
      visit.request().await;
      let _ = visit.write(OUTPUT, b"A: b\r\n\r\nhalf").await;
    })
    .await;
    let answer = get(&clients(0), place).await.expect("an answer");
    let error = answer.into_body().collect().await.err();
    assert!(
      error
        .expect("no whole body")
        .to_string()
        .contains("broke off")
    );
  }

  #[tokio::test]
  async fn a_script_without_an_answer_is_a_broken_one() {
    for said in [&b""[..], b"Content-Type: text/html", b"no header\r\n\r\n"] {
      let (place, _) = server(move |mut visit| async move {
        visit.request().await;
        let _ = visit.write(OUTPUT, said).await;
        let _ = visit.write(END, DONE).await;
      })
      .await;
      let error = get(&clients(0), place).await.err();
      assert!(matches!(error, Some(CallError::Broken(_))), "{error:?}");
    }
  }

  #[tokio::test]
  async fn a_server_that_did_nothing_is_told_apart() {
    let (place, _) = server(|mut visit| async move {
      visit.request().await;
      let _ = visit.write(END, &[0, 0, 0, 0, 2, 0, 0, 0]).await;
    })
    .await;
    let error = get(&clients(0), place).await.err();
    assert!(matches!(&error, Some(CallError::Unsent(why)) if why.contains("overloaded")));
    let nobody = Place::Ip(([127, 0, 0, 1], 1).into());
    let error = get(&clients(0), nobody).await.err();
    assert!(matches!(error, Some(CallError::Unsent(_))));
  }

  #[tokio::test]
  async fn a_web_server_is_not_a_script_server() {
    let (place, _) = server(|mut visit| async move {
      let _ = visit.read().await;
      let _ = visit.0.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
    })
    .await;
    let error = get(&clients(0), place).await.err().expect("no answer");
    assert_eq!(error.to_string(), "it doesn't speak FastCGI");
  }

  /// Answers as many requests on one connection as come, but no more than `most`.
  async fn hello(mut visit: Visit, most: usize) {
    for _ in 0..most {
      if visit.request().await.is_none() {
        return;
      }
      let _ = visit.write(OUTPUT, b"A: b\r\n\r\nhello").await;
      let _ = visit.write(END, DONE).await;
    }
  }

  #[tokio::test]
  async fn connections_are_kept_when_the_config_says_so() {
    for (keep, expected) in [(0, 3), (2, 1)] {
      let (place, count) = server(|visit| hello(visit, 10)).await;
      let clients = clients(keep);
      for _ in 0..3 {
        let answer = get(&clients, place).await.expect("an answer");
        assert_eq!(text(answer).await, "hello");
        // The connection comes back a moment after the last piece.
        tokio::time::sleep(Duration::from_millis(50)).await;
      }
      assert_eq!(count.load(Ordering::Relaxed), expected, "keep = {keep}");
    }
  }

  #[tokio::test]
  async fn a_closed_connection_is_not_used_again() {
    let (place, count) = server(|visit| hello(visit, 1)).await;
    let clients = clients(2);
    for _ in 0..3 {
      let answer = get(&clients, place).await.expect("an answer");
      assert_eq!(text(answer).await, "hello");
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(count.load(Ordering::Relaxed), 3);
  }

  #[tokio::test]
  async fn what_can_not_be_repeated_takes_the_place_of_an_old_connection() {
    let (gone, mut is_gone) = tokio::sync::mpsc::channel(1);
    let (place, count) = server(move |visit| {
      let gone = gone.clone();
      async move {
        hello(visit, 10).await;
        let _ = gone.send(()).await;
      }
    })
    .await;
    let clients = clients(2);
    for (method, connections) in [
      (Method::GET, 1),
      (Method::GET, 1),
      (Method::POST, 2),
      (Method::GET, 2),
    ] {
      let request = Request::builder().method(&method);
      let request = request.body(Empty::<Bytes>::new()).expect("a request");
      let answer = send(&clients, place, request).await.expect("an answer");
      assert_eq!(text(answer).await, "hello");
      assert_eq!(count.load(Ordering::Relaxed), connections, "{method}");
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let old = timeout(Duration::from_secs(5), is_gone.recv()).await;
    assert_eq!(old, Ok(Some(())), "the first one is closed");
    assert!(is_gone.try_recv().is_err(), "the second one is kept");
  }

  #[tokio::test]
  async fn a_server_that_leaves_an_old_connection_without_an_answer_is_told_apart() {
    // Whether it has read everything decides if the connection ends or is reset.
    for reads_all in [true, false] {
      let (place, count) = server(move |mut visit| async move {
        if visit.request().await.is_some() {
          let _ = visit.write(OUTPUT, b"A: b\r\n\r\nhello").await;
          let _ = visit.write(END, DONE).await;
        }
        if reads_all {
          let _ = visit.request().await;
        } else {
          let _ = visit.read().await;
        }
      })
      .await;
      let clients = clients(2);
      let answer = get(&clients, place).await.expect("an answer");
      assert_eq!(text(answer).await, "hello");
      tokio::time::sleep(Duration::from_millis(50)).await;
      let error = get(&clients, place).await.err().expect("no answer");
      assert!(matches!(error, CallError::Stale), "{reads_all}: {error}");
      assert_eq!(count.load(Ordering::Relaxed), 1);
    }
  }

  #[tokio::test]
  async fn a_head_has_no_body() {
    let (place, _) = server(|visit| hello(visit, 1)).await;
    let request = Request::builder().method(Method::HEAD);
    let request = request.body(Empty::<Bytes>::new()).expect("a request");
    let answer = send(&clients(0), place, request).await.expect("an answer");
    assert_eq!(text(answer).await, "");
  }

  #[tokio::test]
  async fn garbage_does_no_harm() {
    for seed in 0..200 {
      let (place, _) = server(move |mut visit| async move {
        let mut random = fastrand::Rng::with_seed(seed);
        let _ = visit.read().await;
        let mut bytes: Vec<u8> = (0..random.usize(0..600)).map(|_| random.u8(..)).collect();
        // Most of it looks right at first.
        if let Some(start) = bytes.get_mut(..6) {
          start.copy_from_slice(&[1, random.u8(1..12), 0, 1, 0, random.u8(..)]);
        }
        let _ = visit.0.write_all(&bytes).await;
      })
      .await;
      if let Ok(answer) = get(&clients(1), place).await {
        let _ = answer.into_body().collect().await;
      }
    }
  }
}
