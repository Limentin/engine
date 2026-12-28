//! The cache with a server that only exists here.
#![cfg(test)]

mod tests {
  use std::path::Path;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex, PoisonError};
  use std::time::Duration;

  use bytes::Bytes;
  use http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode, header};
  use http_body_util::channel::Channel;
  use http_body_util::{BodyExt, Full};
  use limentin_cache::{Answer, Body, Cache, Fetched, How, Key, Purge, Request, Source};
  use limentin_config::{Caching, Disk};
  use tokio::time::{sleep, timeout};

  const SOON: Duration = Duration::from_secs(10);
  const MEGABYTE: u64 = 1024 * 1024;

  type Handler = dyn Fn(&HeaderMap) -> Response<Body> + Send + Sync;

  #[derive(Clone)]
  struct Server {
    answer: Arc<Handler>,
    asked: Arc<AtomicUsize>,
    pause: Duration,
  }

  impl Server {
    fn new(answer: impl Fn(&HeaderMap) -> Response<Body> + Send + Sync + 'static) -> Self {
      Self {
        answer: Arc::new(answer),
        asked: Arc::default(),
        pause: Duration::from_millis(50),
      }
    }

    fn count(&self) -> usize {
      self.asked.load(Ordering::SeqCst)
    }
  }

  impl Source for Server {
    type Trouble = &'static str;
    type More = ();

    async fn ask(&self, headers: HeaderMap) -> Result<Fetched<()>, &'static str> {
      self.asked.fetch_add(1, Ordering::SeqCst);
      sleep(self.pause).await;
      let response = (self.answer)(&headers);
      if response.status() == StatusCode::IM_A_TEAPOT {
        return Err("no server");
      }
      Ok(Fetched {
        response,
        names: vec!["backend:80".to_owned()],
        more: (),
      })
    }
  }

  fn full(bytes: impl Into<Bytes>) -> Body {
    let body = Full::new(bytes.into());
    body.map_err(|never| match never {}).boxed_unsync()
  }

  fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> Response<Body> {
    let mut response = Response::builder().status(status);
    for (name, value) in headers {
      response = response.header(*name, *value);
    }
    response.body(full(body.to_owned())).expect("an answer")
  }

  fn config(disk: Option<&Path>) -> limentin_config::Cache {
    limentin_config::Cache {
      name: "c".try_into().expect("a name"),
      memory: 16 * MEGABYTE,
      disk: disk.map(|folder| Disk {
        folder: folder.to_owned(),
        most: 16 * MEGABYTE,
        answers: 1000,
      }),
      largest: MEGABYTE,
    }
  }

  fn rules() -> Caching {
    Caching {
      cache: "c".try_into().expect("a name"),
      seconds: Vec::new(),
      ignores_server: false,
      key: Vec::new(),
      without_query: Vec::new(),
      without_cookies: false,
      without_headers: Vec::new(),
      stale_on_error: None,
      stale_while_refresh: None,
      parts: None,
      obeys_clients: false,
      tags: HeaderName::from_static("cache-tag"),
      tells: false,
    }
  }

  fn request(rules: Caching, address: &str, headers: &[(&'static str, &'static str)]) -> Request {
    let headers = headers.iter();
    let headers = headers.map(|(name, value)| {
      (
        HeaderName::from_static(name),
        HeaderValue::from_static(value),
      )
    });
    Request {
      key: Key {
        address: address.into(),
        more: "".into(),
      },
      headers: headers.collect(),
      is_head: false,
      rules: Arc::new(rules),
    }
  }

  struct Got {
    how: &'static str,
    status: u16,
    headers: HeaderMap,
    body: Bytes,
  }

  type Kept = Arc<Cache<&'static str>>;

  async fn ask(cache: &Kept, server: &Server, request: Request) -> Got {
    let answer = cache.answer(|| server.clone(), request);
    let answer = timeout(SOON, answer).await.expect("in time");
    let (response, how) = match answer {
      Answer::Kept { response, how, .. } => (response, how.name()),
      Answer::Passed(fetched) => (fetched.response, "passed"),
      Answer::Yourself => (answer_text(200, "yourself"), "yourself"),
      Answer::Nothing => (answer_text(504, "nothing"), "nothing"),
      Answer::Trouble(text) => (answer_text(502, text), "trouble"),
    };
    let (parts, body) = response.into_parts();
    let body = timeout(SOON, body.collect()).await.expect("in time");
    Got {
      how,
      status: parts.status.as_u16(),
      headers: parts.headers,
      body: body.expect("a whole body").to_bytes(),
    }
  }

  fn answer_text(status: u16, text: &str) -> Response<Body> {
    answer(status, &[], text)
  }

  const MINUTE: (&str, &str) = ("cache-control", "max-age=60");

  #[tokio::test]
  async fn the_second_one_gets_what_the_first_one_got() {
    let server = Server::new(|_| answer(200, &[MINUTE, ("cache-tag", "a")], "hello"));
    let cache = Cache::start(config(None));
    for how in ["miss", "hit", "hit"] {
      let got = ask(&cache, &server, request(rules(), "a", &[])).await;
      assert_eq!((got.how, &*got.body), (how, &b"hello"[..]));
      assert_eq!(got.headers.contains_key(header::AGE), how == "hit");
      assert!(!got.headers.contains_key("cache-tag"));
    }
    let mut head = request(rules(), "a", &[]);
    head.is_head = true;
    let got = ask(&cache, &server, head.clone()).await;
    assert_eq!((got.how, got.body.len()), ("hit", 0));
    let length = got.headers.get(header::CONTENT_LENGTH);
    assert_eq!(length.expect("a length"), "5");
    head.key.address = "b".into();
    assert_eq!(ask(&cache, &server, head).await.how, "yourself");
    assert_eq!(server.count(), 1);
    let hits = cache.counts().find(|(how, _)| *how == How::Hit);
    assert_eq!(hits, Some((How::Hit, 3)));
  }

  #[tokio::test]
  async fn one_request_is_enough_for_many_clients() {
    let server = Server::new(|request| {
      if request.contains_key(header::IF_NONE_MATCH) {
        return answer(304, &[("cache-control", "max-age=1")], "");
      }
      let headers = [("cache-control", "max-age=1"), ("etag", "\"a\"")];
      answer(200, &headers, &"x".repeat(100_000))
    });
    let cache = Cache::start(config(None));
    for (round, first) in [(1, "miss"), (2, "revalidated")] {
      let clients = (0..1000).map(|_| {
        let (cache, server) = (Arc::clone(&cache), server.clone());
        tokio::spawn(async move { ask(&cache, &server, request(rules(), "a", &[])).await })
      });
      let clients: Vec<_> = clients.collect();
      let mut ways = Vec::new();
      for client in clients {
        let got = client.await.expect("an answer");
        assert_eq!(got.body.len(), 100_000);
        ways.push(got.how);
      }
      assert_eq!(ways.iter().filter(|how| **how == first).count(), 1);
      assert_eq!(ways.iter().filter(|how| **how == "shared").count(), 999);
      assert_eq!(server.count(), round);
      sleep(Duration::from_millis(1100)).await;
    }
  }

  #[tokio::test]
  async fn clients_read_a_body_while_it_comes() {
    let sender = Arc::new(Mutex::new(None));
    let theirs = Arc::clone(&sender);
    let server = Server::new(move |_| {
      let (to, body) = Channel::<Bytes, std::io::Error>::new(1);
      *theirs.lock().unwrap_or_else(PoisonError::into_inner) = Some(to);
      let body = body.map_err(Into::into).boxed_unsync();
      let response = Response::builder().header("cache-control", "max-age=60");
      response.body(body).expect("an answer")
    });
    let cache = Cache::start(config(None));
    let get = || cache.answer(|| server.clone(), request(rules(), "a", &[]));
    let (first, second) = tokio::join!(get(), get());
    let take = || {
      let mut sender = sender.lock().unwrap_or_else(PoisonError::into_inner);
      sender.take().expect("a sender")
    };
    let mut to = take();
    // Whoever comes while the body does gets its start too.
    let third = get().await;
    to.send_data("one ".into()).await.expect("sent");
    let mut readers = Vec::new();
    for answer in [first, second, third] {
      let Answer::Kept { response, .. } = answer else {
        panic!("not kept");
      };
      let mut body = response.into_body();
      let frame = timeout(SOON, body.frame()).await.expect("in time");
      let data = frame.expect("a frame").expect("no error").into_data();
      assert_eq!(data.expect("bytes"), "one ");
      readers.push(body);
    }
    to.send_data("two".into()).await.expect("sent");
    drop(to);
    for body in readers {
      assert_eq!(body.collect().await.expect("the rest").to_bytes(), "two");
    }
    assert_eq!(
      ask(&cache, &server, request(rules(), "a", &[])).await.how,
      "hit"
    );
    // One that breaks off is no answer.
    let broken = cache.answer(|| server.clone(), request(rules(), "b", &[]));
    let Answer::Kept { response, .. } = broken.await else {
      panic!("not kept");
    };
    let to = take();
    to.abort(std::io::Error::other("gone"));
    assert!(response.into_body().collect().await.is_err());
    let again = cache.answer(|| server.clone(), request(rules(), "b", &[]));
    assert!(matches!(again.await, Answer::Kept { how: How::Miss, .. }));
  }

  #[tokio::test]
  async fn what_only_one_may_get_goes_to_each_on_its_own() {
    let server = Server::new(|_| answer(200, &[("set-cookie", "a=b")], "mine"));
    let cache = Cache::start(config(None));
    let get = || ask(&cache, &server, request(rules(), "a", &[]));
    let (first, second, third) = tokio::join!(get(), get(), get());
    let mut ways = [first.how, second.how, third.how];
    ways.sort_unstable();
    // Those who are told to go themselves send their own requests.
    assert_eq!(ways, ["passed", "yourself", "yourself"]);
    assert_eq!(server.count(), 1);
    assert_eq!(get().await.how, "yourself");
    // The way is free for others.
    let with_cookie = request(rules(), "a", &[("cookie", "x=y")]);
    assert_eq!(ask(&cache, &server, with_cookie).await.how, "passed");
  }

  #[tokio::test]
  async fn a_guess_of_the_config_is_not_for_those_with_cookies() {
    let server = Server::new(|_| answer(200, &[], "anonymous"));
    let cache = Cache::start(config(None));
    let get = |headers| {
      let mut rules = rules();
      rules.seconds = vec![((200, 200), Duration::from_mins(1))];
      ask(&cache, &server, request(rules, "a", headers))
    };
    assert_eq!(get(&[("cookie", "a=b")]).await.how, "passed");
    assert_eq!(get(&[]).await.how, "miss");
    assert_eq!(get(&[]).await.how, "hit");
    assert_eq!(get(&[("cookie", "a=b")]).await.how, "yourself");
  }

  #[tokio::test]
  async fn variants_wait_only_for_their_own() {
    let server = Server::new(|request| {
      let language = request.get(header::ACCEPT_LANGUAGE);
      let language = language.map_or("none", |value| value.to_str().expect("text"));
      answer(200, &[MINUTE, ("vary", "Accept-Language")], language)
    });
    let cache = Cache::start(config(None));
    let get = |language| ask(&cache, &server, request(rules(), "a", language));
    let french: &[_] = &[("accept-language", "fr")];
    let english: &[_] = &[("accept-language", "en")];
    let (a, b, c, d) = tokio::join!(get(french), get(english), get(french), get(english));
    let bodies = [a.body, b.body, c.body, d.body];
    assert_eq!(bodies, ["fr", "en", "fr", "en"]);
    assert_eq!(server.count(), 2);
    assert_eq!(get(english).await.how, "hit");
    assert_eq!(&*get(&[]).await.body, b"none");
  }

  #[tokio::test]
  async fn old_answers_help_when_the_server_does_not() {
    let is_broken = Arc::new(AtomicUsize::new(0));
    let state = Arc::clone(&is_broken);
    let server = Server::new(move |_| match state.load(Ordering::SeqCst) {
      0 => answer(200, &[("cache-control", "max-age=1")], "good"),
      1 => answer(503, &[], "bad"),
      _ => answer(418, &[], ""),
    });
    let cache = Cache::start(config(None));
    let get = |stale: Option<u64>, address| {
      let mut rules = rules();
      rules.stale_on_error = stale.map(Duration::from_secs);
      ask(&cache, &server, request(rules, address, &[]))
    };
    get(Some(60), "a").await;
    get(None, "b").await;
    sleep(Duration::from_millis(1100)).await;
    for (state, wanted) in [(1, ("passed", 503)), (2, ("trouble", 502))] {
      is_broken.store(state, Ordering::SeqCst);
      let got = get(Some(60), "a").await;
      assert_eq!((got.how, &*got.body), ("stale", &b"good"[..]));
      let got = get(None, "b").await;
      let is_told = got.how == "yourself";
      assert!(is_told || (got.how, got.status) == wanted, "{}", got.how);
    }
  }

  #[tokio::test]
  async fn a_short_file_is_renewed_as_a_whole() {
    let server = Server::new(|request| {
      if request.contains_key(header::IF_NONE_MATCH) {
        return answer(503, &[], "");
      }
      assert!(request.contains_key(header::RANGE));
      let headers = [
        ("cache-control", "max-age=1"),
        ("etag", "\"a\""),
        ("content-range", "bytes 0-4/5"),
      ];
      answer(206, &headers, "hello")
    });
    let cache = Cache::start(config(None));
    let get = || {
      let mut rules = rules();
      rules.parts = Some(100);
      rules.stale_on_error = Some(Duration::from_mins(1));
      ask(&cache, &server, request(rules, "a", &[]))
    };
    let got = get().await;
    assert_eq!(
      (got.how, got.status, &*got.body),
      ("miss", 200, &b"hello"[..])
    );
    sleep(Duration::from_millis(1100)).await;
    assert_eq!(get().await.how, "stale");
  }

  #[tokio::test]
  async fn nobody_waits_while_a_new_one_comes() {
    let count = AtomicUsize::new(0);
    let server = Server::new(move |_| {
      let number = count.fetch_add(1, Ordering::SeqCst).to_string();
      let control = "max-age=1, stale-while-revalidate=60";
      answer(200, &[("cache-control", control)], &number)
    });
    let cache = Cache::start(config(None));
    let get = || ask(&cache, &server, request(rules(), "a", &[]));
    assert_eq!(&*get().await.body, b"0");
    sleep(Duration::from_millis(1100)).await;
    for _ in 0..10 {
      let got = get().await;
      assert_eq!((got.how, &*got.body), ("updating", &b"0"[..]));
    }
    sleep(Duration::from_millis(200)).await;
    let got = get().await;
    assert_eq!((got.how, &*got.body), ("hit", &b"1"[..]));
    assert_eq!(server.count(), 2);
  }

  #[tokio::test]
  async fn clients_get_the_part_they_ask_for() {
    let server = Server::new(|request| {
      assert!(!request.contains_key(header::RANGE), "it wants everything");
      answer(200, &[MINUTE, ("etag", "\"a\"")], "0123456789")
    });
    let cache = Cache::start(config(None));
    let get = |headers| ask(&cache, &server, request(rules(), "a", headers));
    for _ in 0..2 {
      // The first time, nobody knows how long the body is before it is there.
      get(&[("range", "bytes=2-4")]).await;
    }
    let got = get(&[("range", "bytes=2-4")]).await;
    assert_eq!((got.status, &*got.body), (206, &b"234"[..]));
    let got = get(&[("if-none-match", "\"a\"")]).await;
    assert_eq!((got.status, got.body.len()), (304, 0));
    assert_eq!(get(&[("range", "bytes=20-")]).await.status, 416);
    assert_eq!(server.count(), 1);
  }

  #[tokio::test]
  async fn a_large_file_comes_in_parts() {
    let whole: Arc<Vec<u8>> = Arc::new((0..350_000_u32).map(|n| n.to_le_bytes()[1]).collect());
    let content = Arc::clone(&whole);
    let tag = Arc::new(AtomicUsize::new(0));
    let theirs = Arc::clone(&tag);
    let server = Server::new(move |request| {
      let mut headers = HeaderMap::new();
      let tag = format!("\"{}\"", theirs.load(Ordering::SeqCst));
      headers.insert(header::ETAG, tag.parse().expect("a tag"));
      headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("max-age=1"));
      let length = u64::try_from(content.len()).expect("a length");
      let (status, pieces) = limentin_request::fit_to_request(request, &mut headers, length, 0);
      let mut body = Vec::new();
      for piece in pieces {
        let limentin_request::Piece::Part(range) = piece else {
          panic!("only one part");
        };
        let place = usize::try_from(range.start).expect("a place");
        let end = usize::try_from(range.end).expect("a place");
        body.extend_from_slice(content.get(place..end).expect("a part"));
      }
      let mut response = Response::new(full(body));
      *response.status_mut() = status;
      *response.headers_mut() = headers;
      response
    });
    let cache = Cache::start(config(None));
    let get = |headers| {
      let mut rules = rules();
      rules.parts = Some(100_000);
      request(rules, "a", headers)
    };
    let got = ask(&cache, &server, get(&[("range", "bytes=150000-250000")])).await;
    assert_eq!(got.status, 206);
    assert_eq!(whole.get(150_000..=250_000), Some(&*got.body));
    assert_eq!(server.count(), 2);
    let got = ask(&cache, &server, get(&[])).await;
    assert_eq!((got.status, got.body.len()), (200, 350_000));
    assert_eq!(*got.body, **whole);
    assert_eq!(server.count(), 4);
    let got = ask(&cache, &server, get(&[("range", "bytes=-10")])).await;
    assert_eq!(whole.get(349_990..), Some(&*got.body));
    assert_eq!(server.count(), 4);
    assert_eq!(server.count(), 4);
    let gone = ask(&cache, &server, get(&[("range", "bytes=900000-")])).await;
    assert_eq!(gone.how, "yourself");
    // The file changes while somebody reads it.
    let answer = cache.answer(|| server.clone(), get(&[])).await;
    let Answer::Kept { response, .. } = answer else {
      panic!("not kept");
    };
    tag.store(1, Ordering::SeqCst);
    cache.purge(&Purge::All);
    assert!(response.into_body().collect().await.is_err());
  }

  #[tokio::test]
  async fn what_is_too_long_flows_through() {
    let server = Server::new(|_| {
      let (mut to, body) = Channel::<Bytes, std::io::Error>::new(1);
      tokio::spawn(async move {
        for _ in 0..50 {
          let sent = to.send_data(Bytes::from(vec![7; 100_000])).await;
          if sent.is_err() {
            return;
          }
        }
      });
      let body = body.map_err(Into::into).boxed_unsync();
      let response = Response::builder().header("cache-control", "max-age=60");
      response.body(body).expect("an answer")
    });
    let cache = Cache::start(config(None));
    let get = || ask(&cache, &server, request(rules(), "a", &[]));
    let (first, second) = tokio::join!(get(), get());
    assert_eq!(
      (first.body.len(), second.body.len()),
      (5_000_000, 5_000_000)
    );
    assert_eq!(get().await.how, "yourself");
    assert_eq!(cache.size().entries, 0);
  }

  #[tokio::test]
  async fn answers_survive_on_disk() {
    let folder = std::env::temp_dir().join(format!("limentin-cache-{}", std::process::id()));
    let foreign = folder.join("ab").join("letter.meta");
    std::fs::create_dir_all(folder.join("ab")).expect("a folder");
    std::fs::write(&foreign, "mine").expect("a file");
    let server = Server::new(|_| answer(200, &[MINUTE, ("cache-tag", "red")], "hello"));
    let cache = Cache::start(config(Some(&folder)));
    for address in ["a", "b", "c"] {
      ask(&cache, &server, request(rules(), address, &[])).await;
    }
    let wait = async |cache: &Kept, count: usize| {
      let there = async {
        while cache.size().entries_on_disk != count {
          sleep(Duration::from_millis(10)).await;
        }
      };
      timeout(SOON, there).await.expect("in time");
    };
    wait(&cache, 3).await;
    cache.purge(&Purge::Address("b".into()));
    wait(&cache, 2).await;
    sleep(Duration::from_millis(100)).await;
    // The next run finds them, but not one that somebody changed.
    let cache = Cache::start(config(Some(&folder)));
    wait(&cache, 2).await;
    let got = ask(&cache, &server, request(rules(), "a", &[])).await;
    assert_eq!((got.how, &*got.body), ("hit", &b"hello"[..]));
    assert_eq!(server.count(), 3);
    for sub in std::fs::read_dir(&folder).expect("a folder") {
      for file in std::fs::read_dir(sub.expect("one").path()).expect("a folder") {
        let path = file.expect("a file").path();
        if path.extension().is_some_and(|kind| kind == "body") {
          std::fs::write(path, "HELLO").expect("a change");
        }
      }
    }
    assert_eq!(
      ask(&cache, &server, request(rules(), "c", &[])).await.how,
      "miss"
    );
    assert_eq!(server.count(), 4);
    // Both are in memory. The first one is on disk too, and the other one may be by now.
    assert_eq!(cache.purge(&Purge::Tag("red".into())), 2);
    assert!(foreign.exists());
    let _ = std::fs::remove_dir_all(folder);
  }

  #[tokio::test]
  async fn a_client_can_ask_for_a_new_one_if_the_config_allows_it() {
    let server = Server::new(|_| answer(200, &[MINUTE], "hello"));
    let cache = Cache::start(config(None));
    let get = |obeys, control| {
      let mut rules = rules();
      rules.obeys_clients = obeys;
      ask(&cache, &server, request(rules, "a", control))
    };
    let new: &[_] = &[("cache-control", "no-cache")];
    let only: &[_] = &[("cache-control", "only-if-cached")];
    assert_eq!(get(true, only).await.how, "nothing");
    assert_eq!(get(true, new).await.how, "miss");
    assert_eq!(get(false, new).await.how, "hit");
    assert_eq!(get(true, new).await.how, "expired");
    assert_eq!(get(true, only).await.how, "hit");
    assert_eq!(
      get(true, &[("cache-control", "no-store")]).await.how,
      "yourself"
    );
  }

  #[tokio::test]
  async fn a_purge_reaches_what_is_on_its_way() {
    let server = Server::new(|_| answer(200, &[MINUTE], "old"));
    let cache = Cache::start(config(None));
    let first = ask(&cache, &server, request(rules(), "a", &[]));
    let purge = async {
      sleep(Duration::from_millis(20)).await;
      cache.purge(&Purge::Address("a".into()));
    };
    let (got, ()) = tokio::join!(first, purge);
    assert_eq!(&*got.body, b"old");
    assert_eq!(
      ask(&cache, &server, request(rules(), "a", &[])).await.how,
      "miss"
    );
  }
}
