//! Requests to AI models and to servers with tools, through a whole gateway.
#![cfg(test)]

mod tests {
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::atomic::{AtomicU32, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use serde_json::{Value, json};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};
  use tokio::time::{sleep, timeout};

  const SOON: Duration = Duration::from_secs(20);

  struct Got {
    /// In small letters, with the line of the request or the status.
    head: String,
    body: String,
  }

  impl Got {
    fn json(&self) -> Value {
      serde_json::from_str(&self.body).unwrap_or_default()
    }

    fn header(&self, name: &str) -> &str {
      let mut lines = self.head.lines();
      let line = lines.find_map(|line| line.strip_prefix(&format!("{name}: ")));
      line.unwrap_or("")
    }

    fn status(&self) -> &str {
      self.head.split(' ').nth(1).unwrap_or("")
    }

    /// The chunks of a stream.
    fn events(&self) -> Vec<String> {
      let events = self.body.split("\n\n");
      let events = events.filter_map(|event| event.split_once("data: "));
      events.map(|(_, data)| data.to_owned()).collect()
    }
  }

  /// Reads one request or answer, whose body has a length or goes on to the end.
  async fn read(stream: &mut TcpStream) -> Option<Got> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
      head.push(stream.read_u8().await.ok()?);
    }
    let head = String::from_utf8_lossy(&head);
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("").to_owned();
    let lines = lines.map(|line| match line.split_once(": ") {
      Some((name, value)) => format!("\n{}: {value}", name.to_ascii_lowercase()),
      None => String::new(),
    });
    let mut got = Got {
      head: first + &lines.collect::<String>(),
      body: String::new(),
    };
    let mut body = Vec::new();
    if let Ok(length) = got.header("content-length").parse::<usize>() {
      body.resize(length, 0);
      stream.read_exact(&mut body).await.ok()?;
    } else if got.header("transfer-encoding") == "chunked" {
      loop {
        let mut size = Vec::new();
        while !size.ends_with(b"\r\n") {
          let Ok(byte) = stream.read_u8().await else {
            body.extend(b"<cut>");
            break;
          };
          size.push(byte);
        }
        let size = String::from_utf8_lossy(&size);
        let size = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        let mut chunk = vec![0; size + 2];
        if stream.read_exact(&mut chunk).await.is_err() || size == 0 {
          break;
        }
        body.extend(chunk.get(..size).unwrap_or_default());
      }
    }
    got.body = String::from_utf8_lossy(&body).into_owned();
    Some(got)
  }

  /// One step of an answer.
  #[derive(Clone)]
  enum Step {
    Say(String),
    Wait(u64),
  }

  type Trouble = fn() -> Vec<Step>;

  fn whole(status: &str, body: &Value) -> Vec<Step> {
    let body = body.to_string();
    vec![Step::Say(format!(
      "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nSet-Cookie: a=b\r\n\
       Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
      body.len()
    ))]
  }

  /// Ends properly only if the last event is `[DONE]`.
  fn stream(events: &[Value]) -> Vec<Step> {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    let mut steps = vec![Step::Say(head.to_owned())];
    for event in events {
      if let Some(time) = event.as_u64() {
        steps.push(Step::Wait(time));
        continue;
      }
      let kind = event["type"]
        .as_str()
        .map(|kind| format!("event: {kind}\n"));
      let data = event
        .as_str()
        .map_or_else(|| event.to_string(), str::to_owned);
      let text = format!("{}data: {data}\n\n", kind.unwrap_or_default());
      steps.push(Step::Say(format!("{:x}\r\n{text}\r\n", text.len())));
      if data == "[DONE]" || data.contains("message_stop") {
        steps.push(Step::Say("0\r\n\r\n".to_owned()));
      }
    }
    steps
  }

  fn word(text: &str) -> Value {
    json!({"id": "c1", "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": null}]})
  }

  fn usage(input: u64, output: u64) -> Value {
    json!({"id": "c1", "choices": [], "usage":
      {"prompt_tokens": input, "completion_tokens": output}})
  }

  struct Provider {
    address: SocketAddr,
    got: Arc<Mutex<Vec<Got>>>,
  }

  impl Provider {
    async fn start(answer: impl Fn(&Got) -> Vec<Step> + Send + Sync + 'static) -> Self {
      let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
      let address = listener.local_addr().expect("an address");
      let got = Arc::new(Mutex::new(Vec::new()));
      let (all, answer) = (Arc::clone(&got), Arc::new(answer));
      tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
          let (all, answer) = (Arc::clone(&all), Arc::clone(&answer));
          tokio::spawn(async move {
            let Some(got) = read(&mut stream).await else {
              return;
            };
            let steps = answer(&got);
            all.lock().expect("no panic").push(got);
            for step in steps {
              match step {
                Step::Say(text) => drop(stream.write_all(text.as_bytes()).await),
                Step::Wait(time) => sleep(Duration::from_millis(time)).await,
              }
            }
          });
        }
      });
      Self { address, got }
    }

    fn count(&self) -> usize {
      self.got.lock().expect("no panic").len()
    }

    fn last(&self) -> Got {
      self.got.lock().expect("no panic").pop().expect("a request")
    }
  }

  /// A port without anybody.
  async fn nobody() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    listener.local_addr().expect("an address")
  }

  fn file(name: &str, content: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("limentin-models-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    let file = folder.join(name);
    std::fs::write(&file, content).expect("a file");
    file
  }

  /// A file of its own, as the tests run at the same time.
  fn key_file() -> PathBuf {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let number = COUNT.fetch_add(1, Ordering::Relaxed);
    file(&format!("key-{number}"), "secret-key\n")
  }

  /// `more` are the lines about models.
  async fn gateway(
    own: &[SocketAddr],
    outside: SocketAddr,
    more: &str,
  ) -> (Arc<Gateway>, SocketAddr) {
    let own: Vec<String> = own.iter().map(|one| format!("\"{one}\"")).collect();
    let key = key_file();
    let text = format!(
      r#"
      [[pools]]
      name = "own"
      servers = [{}]
      [[pools]]
      name = "outside"
      servers = ["{outside}"]
      [[ai_providers]]
      name = "own"
      pool = "own"
      [[ai_providers]]
      name = "outside"
      pool = "outside"
      speaks = "anthropic"
      key_file = "{}"
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      rules = [{{ answer_headers = {{ set = {{ x-who = "${{ai.model}} ${{ai.provider}} ${{ai.target}}" }} }} }}]
      routes = [{{ path = "/", ai = "models" }}]
      {more}
      "#,
      own.join(", "),
      key.display(),
    );
    start(&text).await
  }

  async fn start(text: &str) -> (Arc<Gateway>, SocketAddr) {
    let config = Config::parse(text).expect("a config");
    let gateway = Gateway::start(config).await.expect("a gateway");
    let addresses = gateway.addresses().await;
    let address = addresses.first().copied().expect("an address");
    (gateway, address)
  }

  async fn ask(address: SocketAddr, line: &str, headers: &str, body: &Value) -> Got {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let body = if body.is_null() {
      String::new()
    } else {
      body.to_string()
    };
    let request = format!(
      "{line} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n{headers}Content-Length: {}\r\n\r\n{body}",
      body.len()
    );
    stream.write_all(request.as_bytes()).await.expect("sent");
    let got = timeout(SOON, read(&mut stream)).await;
    got.expect("in time").expect("an answer")
  }

  const CHAT: &str = "POST /v1/chat/completions";

  fn chat(model: &str, stream: bool) -> Value {
    json!({"model": model, "stream": stream, "messages": [{"role": "user", "content": "Hi"}]})
  }

  const BOTH: &str = r#"
    [[ai]]
    name = "models"
    first_word_seconds = 1
    [[ai.models]]
    name = "chat"
    aliases = ["gpt-*"]
    to = [{ provider = "own", model = "qwen", price = { input = 1, output = 2 } }]
    otherwise = [{ provider = "outside", model = "far" }]
  "#;

  fn message() -> Value {
    json!({"id": "msg_1", "type": "message", "model": "far", "stop_reason": "end_turn",
      "content": [{"type": "text", "text": "Hello"}],
      "usage": {"input_tokens": 9, "output_tokens": 3}})
  }

  #[tokio::test]
  async fn a_model_has_another_name_behind_the_gateway() {
    let own = Provider::start(|_| {
      whole(
        "200 OK",
        &json!({"id": "c1", "choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 2}}),
      )
    })
    .await;
    let (gateway, address) = gateway(&[own.address], nobody().await, BOTH).await;
    let headers =
      "Authorization: Bearer mine\r\nX-API-Key: mine\r\nCookie: a=b\r\nX-Request-Id: 5\r\n";
    let got = ask(address, CHAT, headers, &chat("gpt-x", false)).await;
    assert_eq!(got.status(), "200");
    assert_eq!(got.json()["id"], "c1");
    assert_eq!(got.header("x-who"), "gpt-x own qwen");
    assert_eq!(got.header("set-cookie"), "");
    let asked = own.last();
    assert!(asked.head.starts_with("POST /v1/chat/completions "));
    assert_eq!(asked.json()["model"], "qwen");
    assert_eq!(asked.header("x-request-id"), "5");
    assert_eq!(asked.header("host"), own.address.to_string());
    for secret in ["authorization", "x-api-key", "cookie", "x-forwarded-for"] {
      assert_eq!(asked.header(secret), "", "{secret}");
    }
    let status = gateway.status();
    let one = status
      .ai
      .first()
      .and_then(|ai| ai.models.first())
      .expect("one");
    assert_eq!(
      (one.tokens_in, one.tokens_out, one.model.as_str()),
      (7, 2, "chat")
    );
    assert!((one.cost - 0.000_011).abs() < 1e-9);

    let list = ask(address, "GET /v1/models", "", &Value::Null)
      .await
      .json();
    assert_eq!(list["data"][0]["id"], "chat");
    let other = ask(address, CHAT, "", &chat("other", false)).await;
    assert_eq!(
      (other.status(), &other.json()["error"]["code"]),
      ("404", &json!("model_not_found"))
    );
    let twice = "{\"model\":\"chat\",\"model\":\"x\"}";
    let twice: Box<serde_json::value::RawValue> = serde_json::from_str(twice).expect("JSON");
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let text = format!(
      "{CHAT} HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{twice}",
      twice.get().len()
    );
    stream.write_all(text.as_bytes()).await.expect("sent");
    assert_eq!(read(&mut stream).await.expect("an answer").status(), "400");
    assert_eq!(own.count(), 0);
  }

  #[tokio::test]
  async fn a_stream_goes_through_word_by_word_and_is_counted() {
    let own = Provider::start(|_| {
      stream(&[
        word(""),
        word("Hel"),
        word("lo"),
        usage(7, 2),
        "[DONE]".into(),
      ])
    })
    .await;
    let (gateway, address) = gateway(&[own.address], nobody().await, BOTH).await;
    let got = ask(address, CHAT, "", &chat("chat", true)).await;
    assert_eq!(got.header("content-type"), "text/event-stream");
    // Nobody asked for the number of tokens.
    assert_eq!(got.events().len(), 4, "{}", got.body);
    assert_eq!(own.last().json()["stream_options"]["include_usage"], true);
    let mut asked = chat("chat", true);
    asked["stream_options"] = json!({"include_usage": true});
    assert_eq!(ask(address, CHAT, "", &asked).await.events().len(), 5);
    let status = gateway.status();
    let one = status
      .ai
      .first()
      .and_then(|ai| ai.models.first())
      .expect("one");
    assert_eq!((one.answers, one.tokens_in, one.tokens_out), (2, 14, 4));
  }

  #[tokio::test]
  async fn another_provider_takes_over_in_other_words() {
    let outside = Provider::start(|got| {
      if got.json()["stream"] == true {
        return stream(&[
          json!({"type": "message_start", "message": {"id": "msg_1", "usage": {"input_tokens": 9}}}),
          json!({"type": "content_block_delta", "delta": {"type": "text_delta", "text": "Hello"}}),
          json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 3}}),
          json!({"type": "message_stop"}),
        ]);
      }
      whole("200 OK", &message())
    })
    .await;
    // Each of them is no answer.
    let troubles: [(&str, Trouble); 6] = [
      ("busy", || {
        whole(
          "503 Service Unavailable",
          &json!({"error": {"message": "busy"}}),
        )
      }),
      ("no key", || whole("401 Unauthorized", &json!({}))),
      ("nothing", Vec::new),
      ("an error at once", || {
        stream(&[word(""), json!({"error": {"message": "full"}})])
      }),
      ("cut", || stream(&[word("")])),
      ("silent", || {
        stream(&[word(""), json!(3000), word("Hi"), "[DONE]".into()])
      }),
    ];
    for (name, trouble) in troubles {
      let own = Provider::start(move |_| trouble()).await;
      let (_gateway, address) = gateway(&[own.address], outside.address, BOTH).await;
      let got = ask(address, CHAT, "", &chat("chat", true)).await;
      assert_eq!(got.status(), "200", "{name}: {}", got.body);
      assert_eq!(got.header("x-who"), "chat outside far", "{name}");
      let events = got.events();
      assert_eq!(events.last().map(String::as_str), Some("[DONE]"), "{name}");
      assert!(
        events
          .iter()
          .any(|event| event.contains("\"content\":\"Hello\""))
      );
      assert!(!got.body.contains("full"));
      let asked = outside.last();
      assert!(asked.head.starts_with("POST /v1/messages "));
      assert_eq!(asked.header("x-api-key"), "secret-key");
      assert_eq!(asked.json()["messages"][0]["content"][0]["text"], "Hi");
    }
    // Also when nobody is there at all, and for a whole answer.
    let (_gateway, address) = gateway(&[nobody().await], outside.address, BOTH).await;
    let mut asked = chat("chat", false);
    asked["temperature"] = 0.5.into();
    let got = ask(address, CHAT, "", &asked).await;
    assert_eq!(got.json()["choices"][0]["message"]["content"], "Hello");
    assert_eq!(got.header("limentin-left-out"), "temperature");
  }

  #[tokio::test]
  async fn a_broken_answer_is_never_begun_again() {
    let own = Provider::start(|_| stream(&[word("Hel")])).await;
    let outside = Provider::start(|_| whole("200 OK", &message())).await;
    let (gateway, address) = gateway(&[own.address], outside.address, BOTH).await;
    let got = ask(address, CHAT, "", &chat("chat", true)).await;
    assert!(
      got.body.contains("Hel") && got.body.ends_with("<cut>"),
      "{}",
      got.body
    );
    assert_eq!(outside.count(), 0);
    // Nobody said what it took, so it is an estimate.
    sleep(Duration::from_millis(100)).await;
    let status = gateway.status();
    let one = status
      .ai
      .first()
      .and_then(|ai| ai.models.first())
      .expect("one");
    assert!(one.tokens_in > 5 && one.tokens_out == 1, "{one:?}");
  }

  #[tokio::test]
  async fn mistakes_of_the_client_are_its_own() {
    let own = Provider::start(|_| {
      whole(
        "400 Bad Request",
        &json!({"error": {"message": "too long"}}),
      )
    })
    .await;
    let outside = Provider::start(|_| whole("200 OK", &message())).await;
    let (_gateway, address) = gateway(&[own.address], outside.address, BOTH).await;
    let got = ask(address, CHAT, "", &chat("chat", false)).await;
    assert_eq!(
      (got.status(), &got.json()["error"]["message"]),
      ("400", &json!("too long"))
    );
    assert_eq!(outside.count(), 0);
    // The last word of somebody is worth more than that nobody can do it.
    let busy = Provider::start(|_| {
      whole(
        "429 Too Many Requests",
        &json!({"type": "error", "error": {"type": "rate_limit_error", "message": "slow"}}),
      )
    })
    .await;
    let (_gateway, address) = self::gateway(&[nobody().await], busy.address, BOTH).await;
    let got = ask(address, CHAT, "", &chat("chat", false)).await;
    assert_eq!(
      (got.status(), &got.json()["error"]["message"]),
      ("429", &json!("slow"))
    );
    assert_eq!(busy.count(), 1);
    let (_gateway, address) = self::gateway(&[nobody().await], nobody().await, BOTH).await;
    let got = ask(address, CHAT, "", &chat("chat", false)).await;
    assert_eq!(
      (got.status(), &got.json()["error"]["type"]),
      ("503", &json!("api_error"))
    );
  }

  #[tokio::test]
  async fn whoever_is_over_the_budget_is_refused() {
    let own = Provider::start(|_| {
      whole(
        "200 OK",
        &json!({"usage": {"prompt_tokens": 90, "completion_tokens": 20}}),
      )
    })
    .await;
    let usage = file("usage", "{}");
    let start = "name = \"models\"";
    let with_file = format!("{start}\nusage_file = \"{}\"", usage.display());
    let budget = "[[ai.budgets]]\nname = \"each\"\nby = \"${header.x-user}\"\n\
                  tokens = 100\nper = \"month\"\n";
    let more = BOTH.replacen(start, &with_file, 1) + budget;
    let (gateway, address) = gateway(&[own.address], nobody().await, &more).await;
    let ask = |address, who: &str| {
      let headers = format!("X-User: {who}\r\n");
      async move { ask(address, CHAT, &headers, &chat("chat", false)).await }
    };
    assert_eq!(ask(address, "ann").await.status(), "200");
    let refused = ask(address, "ann").await;
    assert_eq!(refused.status(), "429");
    assert!(refused.header("retry-after").parse::<u64>().is_ok());
    assert_eq!(refused.json()["error"]["type"], "rate_limit_error");
    assert_eq!(ask(address, "bob").await.status(), "200");
    assert_eq!(own.count(), 2);
    // Another gateway with the same file knows it too.
    gateway.stop().await;
    let (_gateway, address) = self::gateway(&[own.address], nobody().await, &more).await;
    assert_eq!(ask(address, "ann").await.status(), "429");
    assert_eq!(ask(address, "eve").await.status(), "200");
  }

  #[tokio::test]
  async fn the_least_busy_server_that_knows_the_prompt_is_asked() {
    let server = |waiting: u32| {
      Provider::start(move |got| {
        if got.head.starts_with("GET /metrics") {
          let page = format!(
            "vllm:num_requests_waiting{{a=\"b\"}} {waiting}\nvllm:kv_cache_usage_perc 0.1\n"
          );
          return vec![Step::Say(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
            page.len()
          ))];
        }
        whole("200 OK", &json!({"usage": {"prompt_tokens": 1}}))
      })
    };
    let (busy, idle, other) = (server(9).await, server(0).await, server(0).await);
    let more = BOTH.replace("provider = \"own\"", "provider = \"watched\"")
      + "\n[[ai_providers]]\nname = \"watched\"\npool = \"own\"\nload_path = \"/metrics\"\n";
    let all = [busy.address, idle.address, other.address];
    let (gateway, address) = gateway(&all, nobody().await, &more).await;
    let knows = || {
      let status = gateway.status();
      status
        .ai
        .first()
        .and_then(|ai| ai.servers.get("watched"))
        .map_or(0, Vec::len)
        == 3
    };
    for _ in 0..100 {
      if knows() {
        break;
      }
      sleep(Duration::from_millis(50)).await;
    }
    assert!(knows());
    let chats = |one: &Provider| {
      let got = one.got.lock().expect("no panic");
      got
        .iter()
        .filter(|got| got.head.starts_with("POST"))
        .count()
    };
    let mut first = None;
    for text in ["a", "b", "a", "b", "a", "b"] {
      let mut asked = chat("chat", false);
      asked["messages"][0]["content"] = text.repeat(5000).into();
      let before = chats(&idle);
      assert_eq!(ask(address, CHAT, "", &asked).await.status(), "200");
      // The same start always goes to the same server.
      let is_idle = chats(&idle) > before;
      if text == "a" {
        assert_eq!(*first.get_or_insert(is_idle), is_idle);
      }
    }
    assert_eq!(chats(&busy), 0);
    assert_eq!(chats(&idle) + chats(&other), 6);
  }

  #[tokio::test]
  async fn prompts_stay_private_unless_somebody_wants_them() {
    for (more, is_private) in [("", true), ("capture_prompts = true", false)] {
      let own = Provider::start(|_| stream(&[word("Hello"), usage(7, 2), "[DONE]".into()])).await;
      let more = BOTH.replacen("[[ai.models]]", &format!("{more}\n[[ai.models]]"), 1)
        + "\n[metrics]\nlisten = \"127.0.0.1:0\"\n";
      let (gateway, address) = gateway(&[own.address], nobody().await, &more).await;
      let mut captured = gateway.capture(None, 1, true);
      let mut asked = chat("chat", true);
      asked["messages"][0]["content"] = "a secret".into();
      ask(address, CHAT, "", &asked).await;
      let text = timeout(SOON, captured.recv()).await.expect("in time");
      let text = text.expect("a request");
      assert_eq!(text.contains("a secret"), !is_private, "{text}");
      assert_eq!(text.contains("Hello"), !is_private, "{text}");
      let metrics = gateway.metrics_address().await.expect("an address");
      let page = ask(metrics, "GET /metrics", "", &Value::Null).await.body;
      for wanted in ["_tokens", "_first_word", "own", "qwen"] {
        assert!(page.contains(wanted), "{wanted}: {page}");
      }
    }
  }

  fn tools_config(servers: &[SocketAddr], tools: &str) -> String {
    let servers: Vec<String> = servers.iter().map(|one| format!("\"{one}\"")).collect();
    format!(
      r#"
      [[pools]]
      name = "tools"
      servers = [{}]
      [[mcp]]
      name = "tools"
      pool = "tools"
      tools = [{tools}]
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      rules = [{{ answer_headers = {{ set = {{ x-what = "${{mcp.method}} ${{mcp.name}}" }} }} }}]
      routes = [{{ path = "/mcp", mcp = "tools" }}]
      "#,
      servers.join(", ")
    )
  }

  #[tokio::test]
  async fn only_some_tools_can_be_called() {
    let server = Provider::start(|got| {
      let list = json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "get_x"}, {"name": "drop_x"}]}});
      match got.json()["method"].as_str() {
        Some("tools/list") if got.header("x-stream") == "1" => stream(&[list, "[DONE]".into()]),
        Some("tools/list") => whole("200 OK", &list),
        _ => whole("200 OK", &json!({"jsonrpc": "2.0", "id": 1, "result": {}})),
      }
    })
    .await;
    let rules =
      "{ when = \"header.x-admin == \\\"1\\\"\", allow = [\"*\"] }, { allow = [\"get_*\"] }";
    let (gateway, address) = start(&tools_config(&[server.address], rules)).await;
    let call = |name: &str| json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name}});
    let line = "POST /mcp";
    let good = ask(address, line, "", &call("get_x")).await;
    assert_eq!(good.header("x-what"), "tools/call get_x");
    assert_eq!(good.json()["result"], json!({}));
    let bad = ask(address, line, "", &call("drop_x")).await;
    assert_eq!(bad.json()["error"]["code"], -32602);
    let admin = ask(address, line, "X-Admin: 1\r\n", &call("drop_x")).await;
    assert_eq!(admin.json()["result"], json!({}));
    let differs = ask(address, line, "Mcp-Name: get_x\r\n", &call("drop_x")).await;
    assert_eq!(
      (differs.status(), &differs.json()["error"]["code"]),
      ("400", &json!(-32020))
    );
    assert_eq!(server.count(), 2);
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
    let names = |got: &Got| got.json()["result"]["tools"].as_array().map_or(0, Vec::len);
    assert_eq!(names(&ask(address, line, "", &list).await), 1);
    assert_eq!(names(&ask(address, line, "X-Admin: 1\r\n", &list).await), 2);
    let events = ask(address, line, "X-Stream: 1\r\n", &list).await;
    assert!(events.body.contains("get_x") && !events.body.contains("drop_x"));
    let status = gateway.status();
    assert_eq!(status.mcp.first().map(|one| one.refused_calls), Some(1));
  }

  #[tokio::test]
  async fn a_session_stays_on_its_server() {
    let server = |name: &'static str| {
      Provider::start(move |got| {
        let session = got.header("mcp-session-id").to_owned();
        let body = json!({"id": 1, "result": {"server": name, "session": session}}).to_string();
        vec![Step::Say(format!(
          "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: s-{name}\r\n\
           Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
          body.len()
        ))]
      })
    };
    let (one, two) = (server("one").await, server("two").await);
    let (_gateway, address) = start(&tools_config(&[one.address, two.address], "")).await;
    let message = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"});
    for _ in 0..3 {
      let first = ask(address, "POST /mcp", "", &message).await;
      let session = first.header("mcp-session-id").to_owned();
      let name = first.json()["result"]["server"].clone();
      for line in ["POST /mcp", "GET /mcp", "DELETE /mcp"] {
        let body = if line.starts_with("POST") {
          &message
        } else {
          &Value::Null
        };
        let headers = format!("Mcp-Session-Id: {session}\r\n");
        let next = ask(address, line, &headers, body).await.json();
        assert_eq!(next["result"]["server"], name);
        assert_eq!(
          next["result"]["session"],
          format!("s-{}", name.as_str().unwrap_or(""))
        );
      }
    }
    // A client has to begin again when nobody knows its session.
    let lost = ask(
      address,
      "POST /mcp",
      "Mcp-Session-Id: x.s-one\r\n",
      &message,
    )
    .await;
    assert_eq!(lost.status(), "404");
  }
}
