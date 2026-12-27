//! Talks to a client that somebody else wrote.

#[cfg(test)]
mod tests {
  use std::future::pending;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use bytes::Bytes;
  use h2::client::{SendRequest, handshake};
  use http::{HeaderMap, Request, Response, StatusCode, Version, header};
  use http_body_util::combinators::UnsyncBoxBody;
  use http_body_util::{BodyExt, Full, StreamBody};
  use limentin_http2::{Body, Limits, Stream, serve};
  use limentin_message::{BoxError, Head, ToClient, answer as send_answer};
  use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
  use tokio::sync::oneshot;
  use tokio::time::{sleep, timeout};

  type Answer = Response<UnsyncBoxBody<Bytes, BoxError>>;

  const LIMITS: Limits = Limits {
    head: Duration::from_secs(5),
    idle: Duration::from_secs(60),
  };
  const SOON: Duration = Duration::from_secs(5);

  fn full(text: impl Into<Bytes>) -> UnsyncBoxBody<Bytes, BoxError> {
    Full::new(text.into())
      .map_err(|never| match never {})
      .boxed_unsync()
  }

  /// Serves one connection.
  fn server<F>(
    room: usize,
    answer: impl Fn(Request<Body>) -> F + Send + Sync + 'static,
  ) -> DuplexStream
  where
    F: Future<Output = Answer> + Send,
  {
    let (ours, theirs) = duplex(room);
    tokio::spawn(async move {
      let answer = async |head: Head, mut stream: Stream| {
        let method = head.method.clone();
        let request = head
          .into_request(Version::HTTP_2, stream.body())
          .expect("a request");
        let response = answer(request).await;
        let _ = send_answer(&mut stream, response, &method, LIMITS.idle).await;
      };
      serve(theirs, LIMITS, pending(), answer).await;
    });
    ours
  }

  async fn connect(stream: DuplexStream) -> SendRequest<Bytes> {
    let (client, connection) = handshake(stream).await.expect("HTTP/2");
    tokio::spawn(connection);
    client
  }

  async fn read(mut body: h2::RecvStream) -> Result<Vec<u8>, h2::Error> {
    let mut all = Vec::new();
    while let Some(piece) = body.data().await {
      let piece = piece?;
      body
        .flow_control()
        .release_capacity(piece.len())
        .expect("room");
      all.extend_from_slice(&piece);
    }
    Ok(all)
  }

  fn post(length: Option<usize>) -> Request<()> {
    let mut request = Request::post("https://example.com/a?b");
    if let Some(length) = length {
      request = request.header(header::CONTENT_LENGTH, length);
    }
    request.body(()).expect("a request")
  }

  async fn send(client: &mut SendRequest<Bytes>, body: Vec<u8>) -> (Response<()>, Vec<u8>) {
    let (answer, mut stream) = client.send_request(post(None), false).expect("sent");
    stream.send_data(body.into(), true).expect("sent");
    let answer = timeout(SOON, answer)
      .await
      .expect("in time")
      .expect("an answer");
    let (parts, body) = answer.into_parts();
    let body = timeout(SOON, read(body))
      .await
      .expect("in time")
      .expect("a body");
    (Response::from_parts(parts, ()), body)
  }

  async fn echo(request: Request<Body>) -> Answer {
    let body = request.into_body().collect().await;
    Response::new(full(body.map(|body| body.to_bytes()).unwrap_or_default()))
  }

  #[tokio::test]
  async fn sends_back_what_it_gets() {
    let mut client = connect(server(1000, echo)).await;
    for size in [0, 1, 5000, 16_384, 16_385, 100_000, 3_000_000] {
      let body: Vec<u8> = (0..size).map(|number: u32| (number % 251) as u8).collect();
      let (answer, back) = send(&mut client, body.clone()).await;
      assert_eq!(answer.status(), 200);
      assert_eq!(
        answer.headers().get("content-length").expect("one"),
        &size.to_string()
      );
      assert!(answer.headers().contains_key("date"));
      assert!(back == body, "{size}");
    }
  }

  #[tokio::test]
  async fn answers_many_requests_at_the_same_time() {
    let client = connect(server(100_000, echo)).await;
    let mut all = tokio::task::JoinSet::new();
    for number in 0..100 {
      let client = client.clone();
      all.spawn(async move {
        let body = vec![u8::try_from(number).expect("a byte"); 20_000 + number];
        let (_, back) = send(&mut client.clone(), body.clone()).await;
        assert!(back == body, "{number}");
      });
    }
    while let Some(done) = all.join_next().await {
      done.expect("no panic");
    }
  }

  #[tokio::test]
  async fn a_slow_answer_holds_up_no_other_one() {
    let answer = async |request: Request<Body>| {
      if request.uri().path() == "/slow" {
        sleep(Duration::from_secs(30)).await;
      }
      Response::new(full(request.uri().path().to_owned()))
    };
    tokio::time::pause();
    let mut client = connect(server(10_000, answer)).await;
    let ask = |path: &str| {
      Request::get(format!("https://a{path}"))
        .body(())
        .expect("a request")
    };
    let (slow, _) = client.send_request(ask("/slow"), true).expect("sent");
    let (fast, _) = client.send_request(ask("/fast"), true).expect("sent");
    let begun = tokio::time::Instant::now();
    let fast = read(fast.await.expect("an answer").into_body()).await;
    assert_eq!(fast.expect("a body"), b"/fast");
    assert!(begun.elapsed() < Duration::from_secs(1));
    let slow = read(slow.await.expect("an answer").into_body()).await;
    assert_eq!(slow.expect("a body"), b"/slow");
  }

  #[tokio::test]
  async fn trailers_go_both_ways() {
    let answer = async |request: Request<Body>| {
      let body = request.into_body().collect().await.expect("a body");
      let trailers = body.trailers().expect("trailers").clone();
      let frames = [
        Ok(http_body::Frame::data(Bytes::from("x"))),
        Ok(http_body::Frame::trailers(trailers)),
      ];
      Response::new(StreamBody::new(futures(frames)).boxed_unsync())
    };
    let mut client = connect(server(10_000, answer)).await;
    let (answer, mut stream) = client.send_request(post(None), false).expect("sent");
    stream.send_data("y".into(), false).expect("sent");
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", 7.into());
    stream.send_trailers(trailers.clone()).expect("sent");
    let mut body = answer.await.expect("an answer").into_body();
    assert_eq!(body.data().await.expect("data").expect("good"), "x");
    assert_eq!(body.trailers().await.expect("good"), Some(trailers));
  }

  fn futures<T>(all: impl IntoIterator<Item = T>) -> impl futures_util::Stream<Item = T> {
    futures_util::stream::iter(all)
  }

  #[tokio::test]
  async fn a_body_has_to_be_as_long_as_its_head_says() {
    let mut client = connect(server(10_000, echo)).await;
    for (said, sent, is_good) in [(5, "hello", true), (5, "hell", false), (5, "hello!", false)] {
      let (answer, mut stream) = client.send_request(post(Some(said)), false).expect("sent");
      stream.send_data(sent.into(), true).expect("sent");
      assert_eq!(answer.await.is_ok(), is_good, "{sent}");
    }
  }

  #[tokio::test]
  async fn an_answer_to_head_or_without_a_body_ends_with_its_head() {
    let answer = async |request: Request<Body>| {
      let mut response = Response::new(full("hello"));
      if request.uri().path() == "/none" {
        *response.status_mut() = StatusCode::NO_CONTENT;
      }
      response
        .headers_mut()
        .insert("connection", "close".parse().expect("a value"));
      response
    };
    let mut client = connect(server(10_000, answer)).await;
    for (method, path, length) in [("HEAD", "/", Some("5")), ("GET", "/none", None)] {
      let request = Request::builder()
        .method(method)
        .uri(format!("https://a{path}"));
      let (answer, _) = client
        .send_request(request.body(()).expect("one"), true)
        .expect("sent");
      let answer = answer.await.expect("an answer");
      assert!(answer.body().is_end_stream());
      let said = answer.headers().get("content-length");
      assert_eq!(said.map(|length| length.to_str().expect("a text")), length);
      assert!(!answer.headers().contains_key("connection"));
    }
  }

  #[tokio::test]
  async fn a_client_that_gives_up_ends_the_work() {
    struct Counted(Arc<AtomicUsize>);
    impl Drop for Counted {
      fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
      }
    }
    let ended = Arc::new(AtomicUsize::new(0));
    let (ours, theirs) = duplex(10_000);
    let count = Arc::clone(&ended);
    let answer = move |_: Head, mut stream: Stream| {
      let counted = Counted(Arc::clone(&count));
      async move {
        std::future::poll_fn(|cx| stream.poll_left(cx)).await;
        drop(counted);
      }
    };
    tokio::spawn(async move { serve(theirs, LIMITS, pending(), answer).await });
    let mut client = connect(ours).await;
    let (answer, mut stream) = client.send_request(post(None), false).expect("sent");
    sleep(Duration::from_millis(50)).await;
    assert_eq!(ended.load(Ordering::SeqCst), 0);
    stream.send_reset(h2::Reason::CANCEL);
    assert!(answer.await.is_err());
    let all_ended = async {
      while ended.load(Ordering::SeqCst) == 0 {
        sleep(Duration::from_millis(1)).await;
      }
    };
    timeout(SOON, all_ended).await.expect("it ends");
  }

  #[tokio::test]
  async fn leaving_lets_open_requests_finish() {
    let (leave, left) = oneshot::channel::<()>();
    let (ours, theirs) = duplex(10_000);
    let answer = async |head: Head, mut stream: Stream| {
      sleep(Duration::from_millis(200)).await;
      let late = Response::new(full("late"));
      let _ = send_answer(&mut stream, late, &head.method, LIMITS.idle).await;
    };
    let serving = tokio::spawn(async move {
      let leave = async { drop(left.await) };
      serve(theirs, LIMITS, leave, answer).await;
    });
    let mut client = connect(ours).await;
    let (answer, mut stream) = client.send_request(post(None), false).expect("sent");
    stream.send_data(Bytes::new(), true).expect("sent");
    sleep(Duration::from_millis(50)).await;
    leave.send(()).expect("it listens");
    let body = read(answer.await.expect("an answer").into_body()).await;
    assert_eq!(body.expect("a body"), b"late");
    timeout(SOON, serving)
      .await
      .expect("in time")
      .expect("no panic");
    assert!(client.ready().await.is_err());
  }

  /// Sends bytes and reads until the connection ends.
  async fn talk(bytes: &[u8]) -> Vec<u8> {
    let mut stream = server(1_000_000, echo);
    stream
      .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
      .await
      .expect("sent");
    stream.write_all(&frame(4, 0, 0, &[])).await.expect("sent");
    let _ = stream.write_all(bytes).await;
    let mut all = Vec::new();
    let _ = timeout(Duration::from_millis(300), stream.read_to_end(&mut all)).await;
    all
  }

  fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len())
      .expect("a length")
      .to_be_bytes();
    let mut all = length.get(1..).expect("three bytes").to_vec();
    all.extend([kind, flags]);
    all.extend(stream.to_be_bytes());
    all.extend(payload);
    all
  }

  /// The code of the goodbye at the end, if there is one.
  fn code(all: &[u8]) -> Option<u8> {
    let start = all.len().checked_sub(17)?;
    let last = all.get(start..)?;
    (last.get(3) == Some(&7)).then(|| last.last().copied())?
  }

  /// `GET / https`, and `a` as the host.
  const HEAD: &[u8] = &[0x82, 0x84, 0x87, 0x41, 1, b'a'];

  #[tokio::test]
  async fn ends_a_connection_that_asks_only_to_give_up() {
    let mut bytes = Vec::new();
    for number in 0..1000 {
      let id = number * 2 + 1;
      bytes.extend(frame(1, 4, id, HEAD));
      bytes.extend(frame(3, 0, id, &[0, 0, 0, 8]));
    }
    assert_eq!(code(&talk(&bytes).await), Some(11));
    // As many that get their answers are fine.
    let good: Vec<u8> = (0..100)
      .flat_map(|number| frame(1, 5, number * 2 + 1, HEAD))
      .collect();
    assert_eq!(code(&talk(&good).await), None);
  }

  /// The client never gives up a request itself. It makes us do it (CVE-2025-8671).
  #[tokio::test]
  async fn ends_a_connection_that_makes_us_give_up() {
    let trick = |name: &str, id: u32| match name {
      "no window" => frame(8, 0, id, &[0; 4]),
      "too much window" => frame(8, 0, id, &0x7fff_ffff_u32.to_be_bytes()),
      "a wrong priority" => frame(2, 0, id, &[0; 4]),
      "a request after itself" => frame(2, 0, id, &[&id.to_be_bytes()[..], &[1]].concat()),
      _ => frame(1, 4, id, HEAD),
    };
    for name in [
      "no window",
      "too much window",
      "a wrong priority",
      "a request after itself",
      "wrong trailers",
    ] {
      // Never many at the same time, so nothing else gets in the way.
      let mut stream = server(1_000_000, echo);
      let start = [
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        &frame(4, 0, 0, &[])[..],
      ]
      .concat();
      stream.write_all(&start).await.expect("sent");
      let mut all = Vec::new();
      for number in 0..400 {
        let id = number * 2 + 1;
        let bytes = [frame(1, 4, id, HEAD), trick(name, id)].concat();
        if stream.write_all(&bytes).await.is_err() {
          break;
        }
        // The answer to it.
        let _ = timeout(SOON, stream.read_buf(&mut all)).await;
      }
      let _ = timeout(Duration::from_millis(300), stream.read_to_end(&mut all)).await;
      assert_eq!(code(&all), Some(11), "{name}");
    }
  }

  /// One byte can stand for a header with 4 KB that came before.
  #[tokio::test]
  async fn ends_a_connection_whose_heads_grow_too_much() {
    let mut large = vec![0x40, 1, b'x', 0x7f, 0xa1, 0x1e];
    large.extend([b'v'; 4000]);
    let first = frame(1, 5, 1, &[HEAD, &large].concat());
    let bomb = |id: u32| {
      frame(
        1,
        5,
        id,
        &[&[0x82, 0x84, 0x87][..], &[0xbe; 10_000]].concat(),
      )
    };
    let bytes = [first.clone(), bomb(3)].concat();
    assert_eq!(code(&talk(&bytes).await), Some(9));
    // Somebody with a few cookies too many only hears that they are too many.
    let few = frame(1, 5, 3, &[&[0x82, 0x84, 0x87][..], &[0xbe; 20]].concat());
    let answers = talk(&[first, few].concat()).await;
    assert_eq!(code(&answers), None);
  }

  #[tokio::test]
  async fn ends_a_connection_that_sends_only_noise() {
    let pings: Vec<u8> = (0..11_000).flat_map(|_| frame(6, 1, 0, &[0; 8])).collect();
    assert_eq!(code(&talk(&pings).await), Some(11));
    let few: Vec<u8> = (0..100).flat_map(|_| frame(6, 1, 0, &[0; 8])).collect();
    assert_eq!(code(&talk(&few).await), None);
  }

  #[tokio::test]
  async fn a_head_has_an_end() {
    let mut bytes = frame(1, 1, 1, HEAD);
    for _ in 0..100 {
      bytes.extend(frame(9, 0, 1, &[]));
    }
    assert_eq!(code(&talk(&bytes).await), Some(11));
    let mut whole = frame(1, 1, 1, HEAD);
    whole.extend(frame(9, 4, 1, &[]));
    assert_eq!(code(&talk(&whole).await), None);
  }

  #[tokio::test]
  async fn a_client_cannot_send_more_than_it_may() {
    let hold = async |_: Request<Body>| -> Answer { pending().await };
    let mut stream = server(4_000_000, hold);
    stream
      .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
      .await
      .expect("sent");
    let mut bytes = frame(4, 0, 0, &[]);
    bytes.extend(frame(1, 4, 1, HEAD));
    for _ in 0..17 {
      bytes.extend(frame(0, 0, 1, &[0; 16_384]));
    }
    stream.write_all(&bytes).await.expect("sent");
    let mut all = Vec::new();
    let _ = timeout(Duration::from_millis(300), stream.read_to_end(&mut all)).await;
    let reset = frame(3, 0, 1, &[0, 0, 0, 3]);
    assert!(all.windows(reset.len()).any(|part| part == reset));
  }

  #[tokio::test]
  async fn any_bytes_end_well() {
    let mut random = 12_345_u64;
    let mut next = || {
      random = random
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1);
      (random >> 33) as u8
    };
    for round in 0..200 {
      let mut bytes = Vec::new();
      for _ in 0..20 {
        let payload: Vec<u8> = (0..next() % 40).map(|_| next()).collect();
        bytes.extend(frame(next() % 11, next(), u32::from(next() % 8), &payload));
        if round % 2 == 0 {
          bytes.extend(frame(1, 4, u32::from(next()) | 1, HEAD));
        }
      }
      let cut = usize::from(next()) * bytes.len() / 255;
      let mut stream = server(100_000, echo);
      stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .expect("sent");
      stream.write_all(&frame(4, 0, 0, &[])).await.expect("sent");
      let _ = stream.write_all(bytes.get(..cut).expect("a part")).await;
      let _ = stream.shutdown().await;
      let mut all = Vec::new();
      let end = timeout(SOON, stream.read_to_end(&mut all)).await;
      assert!(end.is_ok(), "round {round}");
    }
  }
}
