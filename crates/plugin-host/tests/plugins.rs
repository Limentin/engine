//! What a plugin can and can't do. The plugin itself is in `tests/plugin`.

#[cfg(test)]
mod tests {
  use std::path::Path;
  use std::sync::Arc;
  use std::time::{Duration, Instant};

  use bytes::Bytes;
  use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
  use http_body_util::{BodyExt, Full};
  use limentin_base::Name;
  use limentin_config::{Config, Plugin as PluginConfig};
  use limentin_plugin_host::{
    Body, Called, Caller, Change, Done, Failed, From, Message, Next, Plugin, Plugins, Step, Visit,
  };

  /// Answers with what it was asked.
  struct Echo;

  impl Caller for Echo {
    fn call<'a>(&'a self, pool: &'a Name, request: Request<Bytes>, most: usize) -> Called<'a> {
      Box::pin(async move {
        let by = request.headers().get("x-by").map(HeaderValue::as_bytes);
        let by = String::from_utf8_lossy(by.unwrap_or_default());
        let text = format!("{pool} {} {} {by}", request.method(), request.uri());
        if text.len() > most {
          return Err("too long".to_owned());
        }
        Ok(Response::new(text.into()))
      })
    }
  }

  fn configs(more: &str) -> Vec<PluginConfig> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let file = folder.join("plugin.wasm");
    let text = format!(
      r#"
    [[plugins]]
    name = "test"
    file = {file:?}
    pools = ["users"]
    files = {{ own = {:?} }}
    {more}
    [[pools]]
    name = "users"
    servers = [{{ address = "127.0.0.1:1" }}]
    [[virtual_servers]]
    name = "web"
    listen = "127.0.0.1:18473"
    routes = [{{ path = "/", pool = "users" }}]
    "#,
      folder.join("plugin/make.sh"),
    );
    Config::parse(&text).expect("a config").plugins
  }

  fn load(more: &str) -> Plugins {
    Plugins::load(&configs(more), None).expect("a plugin")
  }

  fn only(plugins: &Plugins) -> Arc<Plugin> {
    let name = Name::try_from("test").expect("a name");
    Arc::clone(plugins.get(&name).expect("the plugin"))
  }

  async fn open(plugins: &Plugins) -> Visit {
    let visit = only(plugins).open(Arc::new(Echo)).await;
    visit.expect("a copy")
  }

  fn body(text: &'static str) -> Body {
    let body = Full::new(Bytes::from_static(text.as_bytes()));
    body.map_err(|never| match never {}).boxed_unsync()
  }

  fn message(path: &str, text: &'static str) -> Message {
    let mut headers = HeaderMap::new();
    headers.insert("x-secret", HeaderValue::from_static("1"));
    Message {
      method: Method::GET,
      path: path.to_owned(),
      status: None,
      headers,
      body: body(text),
      pool: None,
      has_new_body: false,
    }
  }

  async fn ask(plugins: &Plugins, path: &str, text: &'static str) -> Done {
    let facts = vec![("who".to_owned(), "me".to_owned())];
    let visit = open(plugins).await;
    visit.request(message(path, text), facts).await
  }

  /// What the plugin answers itself.
  async fn said(plugins: &Plugins, path: &str) -> String {
    match ask(plugins, path, "").await.next {
      Ok(Next::Answer(answer)) => String::from_utf8_lossy(answer.body()).into_owned(),
      Ok(Next::GoOn | Next::Leave) => "nothing".to_owned(),
      Err(Failed(why)) => format!("failed: {why}"),
    }
  }

  async fn read(body: Body) -> String {
    let read = body.collect().await.expect("a body").to_bytes();
    String::from_utf8_lossy(&read).into_owned()
  }

  #[tokio::test]
  async fn changes_requests() {
    let plugins = load("");
    let done = ask(&plugins, "/old", "").await;
    assert!(matches!(done.next, Ok(Next::GoOn)));
    let message = done.message.expect("the message");
    assert_eq!(message.path, "/new?by=plugin");
    assert_eq!(message.headers.len(), 1);
    assert!(message.headers.contains_key("x-plugin"));
    assert_eq!(said(&plugins, "/answer").await, "no backend");
    let done = ask(&plugins, "/choose?users", "").await;
    let pool = done.message.and_then(|message| message.pool);
    assert_eq!(pool.expect("a pool").as_str(), "users");
  }

  #[tokio::test]
  async fn reads_and_changes_short_bodies() {
    let plugins = load("");
    let message = ask(&plugins, "/body", "short").await.message;
    let message = message.expect("the message");
    assert!(message.has_new_body);
    assert_eq!(read(message.body).await, "SHORT");
    let message = ask(&plugins, "/body", "more than ten bytes").await.message;
    let message = message.expect("the message");
    assert!(!message.has_new_body);
    assert_eq!(read(message.body).await, "more than ten bytes");
  }

  #[tokio::test]
  async fn refuses_what_would_break_a_request() {
    let plugins = load("");
    for (what, wanted) in [
      ("length", "not for plugins"),
      ("value", "can't have"),
      ("path", "not a path"),
      ("status", "no status"),
      ("method", "no such method"),
      ("pool", "doesn't let"),
    ] {
      let answer = said(&plugins, &format!("/bad?{what}")).await;
      assert!(answer.contains(wanted), "{what}: {answer}");
    }
  }

  #[tokio::test]
  async fn knows_only_what_the_config_says() {
    let plugins = load("");
    assert_eq!(said(&plugins, "/fact?who").await, "me");
    assert_eq!(said(&plugins, "/fact?other").await, "nothing");
    assert!(said(&plugins, "/file?own").await.starts_with("#!/bin/sh"));
    assert_eq!(said(&plugins, "/file?other").await, "nothing");
    let called = said(&plugins, "/call?users").await;
    assert_eq!(called, "users GET /called plugin");
    assert!(said(&plugins, "/call?other").await.contains("doesn't let"));
    // No variables, no files, no network.
    assert_eq!(said(&plugins, "/world").await, "0 0 permission denied");
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
  async fn one_that_loops_is_stopped_while_others_go_on() {
    let plugins = Arc::new(load("cpu_ms = 300"));
    let looping = tokio::spawn({
      let plugins = Arc::clone(&plugins);
      async move { ask(&plugins, "/loop", "").await.next.map(|_| ()) }
    });
    let mut others = 0;
    let start = Instant::now();
    tokio::time::sleep(Duration::from_millis(30)).await;
    while !looping.is_finished() {
      assert_eq!(said(&plugins, "/answer").await, "no backend");
      others += 1;
      tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let end = looping.await.expect("no panic");
    let wanted = Failed("it computed for too long".to_owned());
    assert_eq!(end, Err(wanted));
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(others >= 10, "{others} in {:?}", start.elapsed());
  }

  #[tokio::test]
  async fn one_that_waits_too_long_is_stopped() {
    let plugins = load("wait_ms = 100");
    let start = Instant::now();
    let answer = said(&plugins, "/sleep").await;
    assert_eq!(answer, "failed: it waited for too long");
    assert!(start.elapsed() < Duration::from_secs(5));
  }

  #[tokio::test]
  async fn memory_has_a_limit() {
    let answer = said(&load("memory_mb = 20"), "/memory").await;
    assert!(answer.starts_with("failed"), "{answer}");
    assert_eq!(
      said(&load("memory_mb = 1100\ncpu_ms = 60000"), "/memory").await,
      "1000"
    );
  }

  #[tokio::test]
  async fn a_failure_ends_one_copy_and_nothing_else() {
    let plugins = load("");
    assert_eq!(said(&plugins, "/seen").await, "1");
    assert_eq!(said(&plugins, "/seen").await, "2");
    let answer = said(&plugins, "/panic").await;
    assert!(answer.contains("unreachable"), "{answer}");
    assert_eq!(said(&plugins, "/seen").await, "1");
    let numbers = only(&plugins).numbers();
    assert_eq!((numbers.failures, numbers.copies), (1, 0));
  }

  #[tokio::test]
  async fn whoever_passes_on_failure_goes_on_with_what_was_there() {
    for (more, is_changed) in [("on_failure = \"pass\"", false), ("", true)] {
      let done = ask(&load(more), "/half", "body").await;
      assert!(done.next.is_err());
      let message = done.message.expect("the message");
      assert_eq!(message.headers.contains_key("x-plugin"), is_changed);
      assert_eq!(read(message.body).await, "body");
    }
  }

  #[tokio::test]
  async fn every_request_can_get_a_new_copy() {
    let plugins = load("requests_per_instance = 1");
    assert_eq!(said(&plugins, "/seen").await, "1");
    assert_eq!(said(&plugins, "/seen").await, "1");
  }

  #[tokio::test]
  async fn copies_have_a_limit() {
    let plugins = load("instances = 1");
    let first = open(&plugins).await;
    let second = only(&plugins).open(Arc::new(Echo)).await;
    assert!(second.is_err_and(|Failed(why)| why.contains("busy")));
    drop(first);
    assert_eq!(said(&plugins, "/seen").await, "2");
  }

  #[tokio::test]
  async fn bodies_go_through_piece_by_piece() {
    let plugins = load("settings = { steps = \"request-body answer-body\" }");
    let visit = open(&plugins).await;
    assert!(visit.wants(Step::RequestBody) && !visit.wants(Step::Bytes));
    assert_eq!(read(visit.change_request(body("hello"))).await, "HELLO!");
    let answer = visit.change_answer(body("keep")).collect().await;
    let answer = answer.expect("a body");
    assert_eq!(answer.trailers().map(HeaderMap::len), Some(1));
    assert_eq!(answer.to_bytes(), "keep?");
    assert_eq!(read(visit.change_answer(body("drop"))).await, "?");
    let stopped = visit.change_answer(body("stop")).collect().await;
    assert!(stopped.is_err());
  }

  #[tokio::test]
  async fn answers_can_be_changed_and_replaced() {
    let plugins = load("settings = { steps = \"answer-head\" }");
    let answer = |what: &'static str| {
      let mut message = message("/", "body");
      message.status = Some(StatusCode::OK);
      message
        .headers
        .insert("x-do", HeaderValue::from_static(what));
      message
    };
    let done = open(&plugins)
      .await
      .answer(answer("status"), Vec::new())
      .await;
    let message = done.message.expect("the message");
    assert_eq!(message.status, Some(StatusCode::IM_A_TEAPOT));
    let seen = message.headers.get("x-answer");
    assert_eq!(seen.map(HeaderValue::as_bytes), Some(&b"200"[..]));
    let visit = open(&plugins).await;
    let done = visit.answer(answer("replace"), Vec::new()).await;
    assert!(matches!(done.next, Ok(Next::Answer(_))));
  }

  #[tokio::test]
  async fn messages_and_bytes_can_be_changed() {
    let plugins = load("settings = { steps = \"messages bytes\" }");
    let visit = open(&plugins).await;
    let change = visit.message(From::Client, true, b"hi").await;
    assert_eq!(change, Ok(Change::Replace(b"HI".to_vec())));
    let change = visit.message(From::Server, true, b"hi").await;
    assert_eq!(change, Ok(Change::Keep));
    let change = visit.message(From::Client, true, b"drop").await;
    assert_eq!(change, Ok(Change::Replace(Vec::new())));
    assert_eq!(visit.bytes(From::Server, b"a").await, Ok(Change::Keep));
    let facts = vec![("who".to_owned(), "me".to_owned())];
    visit.know(facts).await;
    let change = visit.bytes(From::Server, b"a").await;
    assert_eq!(change, Ok(Change::Replace(b"A".to_vec())));
    let stopped = visit.bytes(From::Client, b"stop").await;
    assert_eq!(stopped, Err(Failed("somebody said stop".to_owned())));
  }

  #[tokio::test]
  async fn tables_and_counters_outlive_a_new_config() {
    let before = load("");
    for wanted in ["1", "2"] {
      assert_eq!(said(&before, "/table").await, wanted);
    }
    let _ = ask(&before, "/count", "").await;
    let same = Plugins::load(&configs(""), Some(&before)).expect("a plugin");
    assert!(Arc::ptr_eq(&only(&before), &only(&same)));
    let configs = configs("cpu_ms = 7");
    let start = Instant::now();
    let after = Plugins::load(&configs, Some(&before)).expect("a plugin");
    let time = start.elapsed();
    assert!(!Arc::ptr_eq(&only(&before), &only(&after)));
    assert_eq!(said(&after, "/table").await, "3", "{time:?}");
    let counters = only(&after).numbers().counters;
    assert_eq!(counters.get("seen"), Some(&2));
  }

  #[tokio::test]
  async fn says_why_a_plugin_can_not_be_used() {
    let bad = load("settings = { x = \"bad settings\" }");
    let error = bad.try_all().await.expect_err("bad settings");
    assert_eq!(error, "plugin test: it doesn't start: the settings are bad");
    let looping = load("cpu_ms = 20\nsettings = { x = \"loop at start\" }");
    let error = looping.try_all().await.expect_err("a loop");
    assert!(error.contains("computed for too long"), "{error}");
    assert_eq!(load("").try_all().await, Ok(()));

    let folder = std::env::temp_dir().join(format!("limentin-plugins-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    let file = folder.join("other.wasm");
    // The second one is WebAssembly, but not a component.
    for (content, wanted) in [
      (&b"hello"[..], "no component"),
      (b"\0asm\x01\0\0\0", "no component"),
      (b"\0asm\x0d\0\x01\0", "doesn't fit"),
    ] {
      std::fs::write(&file, content).expect("a file");
      let mut configs = configs("");
      if let Some(limentin_config::PluginKind::File(one)) =
        configs.first_mut().map(|one| &mut one.kind)
      {
        one.file.clone_from(&file);
      }
      let Err(error) = Plugins::load(&configs, None) else {
        panic!("{content:?} is a plugin");
      };
      assert!(error.contains(wanted), "{error}");
    }
    let _ = std::fs::remove_dir_all(folder);
  }
}
