//! Does one thing for each path, good or bad.

wit_bindgen::generate!({ path: "../../wit", world: "plugin" });

use std::sync::atomic::{AtomicU32, Ordering};

use limentin::plugin::gateway::{self, Level, Outgoing};
use limentin::plugin::message;
use limentin::plugin::table;
use limentin::plugin::types::Reply;

struct Test;

/// Requests that this copy has seen.
static SEEN: AtomicU32 = AtomicU32::new(0);

fn say(text: impl Into<String>) -> Next {
  Next::Answer(Reply {
    status: 200,
    headers: vec![("x-from".to_owned(), b"plugin".to_vec())],
    body: text.into().into_bytes(),
  })
}

fn show(result: Result<impl ToString, String>) -> Next {
  say(result.map_or_else(|error| format!("error: {error}"), |good| good.to_string()))
}

fn upper(piece: Vec<u8>) -> Change {
  match piece.as_slice() {
    b"drop" => Change::Replace(Vec::new()),
    b"keep" => Change::Keep,
    b"stop" => Change::Stop("somebody said stop".to_owned()),
    b"loop" => forever(),
    _ => Change::Replace(piece.to_ascii_uppercase()),
  }
}

fn forever() -> ! {
  let mut number = 0_u64;
  loop {
    number = std::hint::black_box(number.wrapping_add(1));
  }
}

impl Guest for Test {
  fn start(settings: String) -> Result<Steps, String> {
    if settings.contains("bad settings") {
      return Err("the settings are bad".to_owned());
    }
    if settings.contains("loop at start") {
      forever();
    }
    let mut steps = Steps::empty();
    for (name, step) in [
      ("no-request", Steps::empty()),
      ("request-body", Steps::REQUEST_BODY),
      ("answer-head", Steps::ANSWER),
      ("answer-body", Steps::ANSWER_BODY),
      ("messages", Steps::TEXT_MESSAGES | Steps::BINARY_MESSAGES),
      ("bytes", Steps::BYTES),
    ] {
      if settings.contains(name) {
        steps |= step;
      }
    }
    if !settings.contains("no-request") {
      steps |= Steps::REQUEST;
    }
    Ok(steps)
  }

  fn begin() {
    SEEN.fetch_add(1, Ordering::Relaxed);
  }

  fn on_request() -> Next {
    let path = message::path();
    let (path, query) = path.split_once('?').unwrap_or((&path, ""));
    match path {
      "/loop" => forever(),
      "/sleep" => std::thread::sleep(std::time::Duration::from_secs(3600)),
      "/panic" => panic!("on purpose"),
      "/memory" => {
        let mut all = Vec::new();
        for _ in 0..1000 {
          all.push(std::hint::black_box(vec![1_u8; 1024 * 1024]));
        }
        return say(all.len().to_string());
      }
      "/seen" => return say(SEEN.load(Ordering::Relaxed).to_string()),
      "/answer" => return say("no backend"),
      "/leave" => return Next::Leave,
      "/old" => {
        let _ = message::set_path("/new?by=plugin");
        let _ = message::set_header("x-plugin", b"yes");
        message::remove_header("x-secret");
      }
      "/half" => {
        let _ = message::set_header("x-plugin", b"yes");
        panic!("after a change");
      }
      "/header" => {
        let value = message::header("x-ask").unwrap_or_default();
        return say(String::from_utf8_lossy(&value));
      }
      "/bad" => {
        return show(match query {
          "length" => message::set_header("content-length", b"5"),
          "value" => message::set_header("a", b"x\r\nb: 1"),
          "path" => message::set_path("new"),
          "status" => message::set_status(200),
          "method" => message::set_method("CONNECT"),
          "pool" => message::choose_pool("secret"),
          _ => Err("which one?".to_owned()),
        }
        .map(|()| "accepted"));
      }
      "/body" => match message::read_body(10) {
        Ok(mut body) => {
          body.bytes.make_ascii_uppercase();
          message::set_body(&body);
        }
        Err(error) => gateway::log(Level::Warning, &error),
      },
      "/table" => {
        let number = table::add("n", 1, 0);
        return show(number);
      }
      "/fact" => return say(gateway::fact(query).unwrap_or_else(|| "nothing".to_owned())),
      "/file" => {
        let file = gateway::file(query);
        return say(file.map_or_else(
          || "nothing".to_owned(),
          |file| String::from_utf8_lossy(&file).into_owned(),
        ));
      }
      "/count" => gateway::count("seen", 2),
      "/call" => {
        let request = Outgoing {
          method: "GET".to_owned(),
          path: "/called".to_owned(),
          headers: vec![("x-by".to_owned(), b"plugin".to_vec())],
          body: Vec::new(),
        };
        return match gateway::call(query, &request) {
          Ok(answer) => Next::Answer(answer),
          Err(error) => say(format!("error: {error}")),
        };
      }
      "/choose" => {
        let _ = message::choose_pool(query);
      }
      "/world" => {
        let variables = std::env::vars().count();
        let files = std::fs::read_dir("/").map_or(0, Iterator::count);
        let network = std::net::TcpStream::connect("127.0.0.1:1");
        let network = network.map_or_else(|error| error.kind().to_string(), |_| "open".to_owned());
        return say(format!("{variables} {files} {network}"));
      }
      _ => {}
    }
    Next::GoOn
  }

  fn on_request_body(piece: Vec<u8>) -> Change {
    upper(piece)
  }

  fn on_request_end(trailers: Headers) -> Body {
    Body {
      bytes: b"!".to_vec(),
      trailers,
    }
  }

  fn on_answer() -> Next {
    let _ = message::set_header("x-answer", message::status().to_string().as_bytes());
    match message::header("x-do").as_deref() {
      Some(b"replace") => say("another answer"),
      Some(b"status") => {
        let _ = message::set_status(418);
        Next::GoOn
      }
      Some(b"panic") => panic!("on purpose"),
      _ => Next::GoOn,
    }
  }

  fn on_answer_body(piece: Vec<u8>) -> Change {
    upper(piece)
  }

  fn on_answer_end(mut trailers: Headers) -> Body {
    trailers.push(("x-end".to_owned(), b"1".to_vec()));
    Body {
      bytes: b"?".to_vec(),
      trailers,
    }
  }

  fn on_message(by: Side, is_text: bool, message: Vec<u8>) -> Change {
    if by == Side::Server || !is_text {
      return Change::Keep;
    }
    upper(message)
  }

  fn on_bytes(by: Side, piece: Vec<u8>) -> Change {
    if by == Side::Server && gateway::fact("who").is_none() {
      return Change::Keep;
    }
    upper(piece)
  }
}

export!(Test);
