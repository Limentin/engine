//! The way of a request to a model: one provider after the other, until one of them says something.

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use bytes::Bytes;
use http::request::Parts;
use http::uri::PathAndQuery;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use limentin_ai::{Api, Object, Stream, translate_answer, translate_error, translate_request};
use limentin_base::QuietLog;
use limentin_config::Target;
use limentin_http::{Body, full, read_ahead};
use serde_json::{Value, json};
use tokio::time::{timeout, timeout_at};

use crate::plan::{Plan, answer, now, refuse};
use crate::told::{Heard, Telling};
use crate::{Came, Errand, Place, Post};

static TROUBLES: LazyLock<QuietLog> = LazyLock::new(QuietLog::default);

/// Servers of one provider that are asked for one request.
const MOST_SERVERS: usize = 3;
/// Of an answer that comes as a whole.
const LARGEST_ANSWER: usize = 64 * 1024 * 1024;
/// Of one that says why there is none.
const LARGEST_ERROR: usize = 64 * 1024;

/// The version whose words `translate_request` uses.
const ANTHROPIC_VERSION: &str = "2026-10-21";
const LEFT_OUT: HeaderName = HeaderName::from_static("limentin-left-out");

/// What a provider gets of the headers of a client. Everything else, such as cookies and
/// addresses, is nobody's business.
const PASSED: [&str; 7] = [
  "anthropic-beta",
  "anthropic-version",
  "idempotency-key",
  "openai-beta",
  "traceparent",
  "tracestate",
  "x-request-id",
];
/// What clients don't get of the headers of a provider.
const HIDDEN: [&str; 6] = [
  "anthropic-organization-id",
  "content-length",
  "openai-organization",
  "openai-project",
  "set-cookie",
  "strict-transport-security",
];

/// The answer for a client.
pub struct Reply {
  pub response: Response<Body>,
  /// Nothing if the gateway answers itself.
  pub place: Option<Place>,
}

/// A request as one provider gets it.
struct Letter {
  head: Parts,
  path: PathAndQuery,
  body: Bytes,
  is_translated: bool,
  left_out: Vec<String>,
}

/// Why a provider didn't do it.
struct Trouble {
  why: String,
  /// Its own words, which the client gets if nobody else can do it.
  reply: Option<Reply>,
}

enum Outcome {
  Answered(Reply),
  /// Another server of the provider may do better than this one.
  Server(SocketAddr, Trouble),
  /// Only another provider can do better.
  Provider(Trouble),
}

fn trouble(why: impl Into<String>) -> Trouble {
  Trouble {
    why: why.into(),
    reply: None,
  }
}

impl Plan {
  /// Asks one after the other. Whoever takes the place of another one gets the same request, and
  /// the client notices nothing: it has heard nothing yet.
  pub async fn run(mut self, post: &dyn Post) -> Reply {
    let end = tokio::time::Instant::now() + self.account.service.config.whole_answer;
    let mut last = None;
    for target in std::mem::take(&mut self.targets) {
      let model = target.model.clone().unwrap_or_else(|| self.model.clone());
      let letter = match self.write(&target, &model, post) {
        Ok(letter) => letter,
        Err(why) => {
          let response = refuse(self.api, StatusCode::BAD_REQUEST, &why);
          last = Some(Trouble {
            why,
            reply: Some(Reply {
              response,
              place: None,
            }),
          });
          continue;
        }
      };
      let mut avoid = Vec::new();
      while avoid.len() < MOST_SERVERS {
        self.account.goes_to(&self.label, &target, &model);
        let asked = timeout_at(end, self.ask(&target, &letter, post, &avoid)).await;
        let failed = match asked {
          Ok(Outcome::Answered(mut reply)) => {
            let left_out = letter.left_out.join(", ");
            if !left_out.is_empty()
              && let Ok(left_out) = HeaderValue::from_str(&left_out)
            {
              reply.response.headers_mut().insert(LEFT_OUT, left_out);
            }
            return reply;
          }
          Ok(Outcome::Server(server, failed)) => {
            avoid.push(server);
            failed
          }
          Ok(Outcome::Provider(failed)) => {
            self.note(&target, &failed);
            last = Some(self.better(last, failed));
            break;
          }
          Err(_) => {
            self.account.came_back();
            let text = "the answer took longer than it may";
            let response = refuse(self.api, StatusCode::GATEWAY_TIMEOUT, text);
            return Reply {
              response,
              place: None,
            };
          }
        };
        self.note(&target, &failed);
        last = Some(self.better(last, failed));
      }
    }
    if let Some(Trouble {
      reply: Some(reply), ..
    }) = last
    {
      return reply;
    }
    let text = "no provider of this model can answer now";
    Reply {
      response: refuse(self.api, StatusCode::SERVICE_UNAVAILABLE, text),
      place: None,
    }
  }

  fn note(&mut self, target: &Target, failed: &Trouble) {
    self.account.came_back();
    let provider = &target.provider.name;
    TROUBLES.log(&format!("ai provider {provider}: {}", failed.why));
  }

  /// What the client hears in the end: the words of somebody rather than that nobody is there.
  fn better(&self, before: Option<Trouble>, new: Trouble) -> Trouble {
    match before {
      Some(before) if new.reply.is_none() && before.reply.is_some() => before,
      _ => new,
    }
  }

  fn write(&self, target: &Target, model: &str, post: &dyn Post) -> Result<Letter, String> {
    let provider = &target.provider;
    let is_translated = self.api == Api::Chat && provider.speaks_anthropic;
    let mut left_out = Vec::new();
    let body = if is_translated {
      let translated = translate_request(&self.object, model)?;
      left_out = translated.left_out;
      Bytes::from(translated.body.to_string())
    } else {
      let mut object: Object = self.object.clone();
      object.set("model", &model.into());
      let is_chat = matches!(self.api, Api::Chat | Api::Completions);
      if is_chat && self.wants_stream && !self.wants_usage {
        let options: Option<Value> = object.get("stream_options");
        let mut options = options
          .filter(Value::is_object)
          .unwrap_or_else(|| json!({}));
        if let Some(options) = options.as_object_mut() {
          options.insert("include_usage".to_owned(), true.into());
        }
        object.set("stream_options", &options);
      }
      object.write()
    };
    let api = if is_translated {
      Api::Messages
    } else {
      self.api
    };
    let query = self.query.as_ref().filter(|_| !is_translated);
    let query = query.map_or_else(String::new, |query| format!("?{query}"));
    let path = format!("{}{}{query}", provider.base_path, api.path());
    let path: PathAndQuery = path.parse().map_err(|_| "the query is not valid")?;
    let request = Request::new(());
    let (mut head, ()) = request.into_parts();
    head.method = Method::POST;
    head.uri = path.clone().into();
    let names = PASSED.into_iter().map(HeaderName::from_static);
    for name in names.chain(provider.pass_headers.iter().cloned()) {
      for value in self.headers.get_all(&name) {
        head.headers.append(&name, value.clone());
      }
    }
    let json = HeaderValue::from_static("application/json");
    head.headers.insert(header::CONTENT_TYPE, json.clone());
    let stream = HeaderValue::from_static("text/event-stream");
    let accepted = if self.wants_stream { stream } else { json };
    head.headers.insert(header::ACCEPT, accepted);
    head
      .headers
      .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    if is_translated {
      let version = HeaderValue::from_static(ANTHROPIC_VERSION);
      head.headers.insert("anthropic-version", version);
      // It is about the words of the other API.
      head.headers.remove("openai-beta");
    }
    if let Some(file) = &provider.key_file {
      add_key(
        &mut head.headers,
        provider.speaks_anthropic,
        post.secret(file),
      )?;
    }
    Ok(Letter {
      head,
      path,
      body,
      is_translated,
      left_out,
    })
  }

  async fn ask(
    &mut self,
    target: &Target,
    letter: &Letter,
    post: &dyn Post,
    avoid: &[SocketAddr],
  ) -> Outcome {
    let service = Arc::clone(&self.account.service);
    let stations = service.stations.get(&target.provider.name);
    let known = stations.zip(self.blocks.as_ref());
    let score = |server, active| {
      known.map_or(0.0, |(stations, blocks)| {
        stations.score(blocks, server, active, Instant::now())
      })
    };
    let patience = if self.wants_stream {
      service.config.first_word
    } else {
      service.config.whole_answer
    };
    let start = Instant::now();
    let came = post.send(Errand {
      pool: &target.provider.pool,
      head: &letter.head,
      path: &letter.path,
      body: full(letter.body.clone()),
      patience: Some(patience),
      avoid,
      only: None,
      scores: known.map(|_| &score as _),
      is_repeatable: true,
    });
    let Came { answer, place } = match came.await {
      Ok(came) => came,
      Err(why) => return Outcome::Provider(trouble(why)),
    };
    if let Some((stations, blocks)) = known {
      stations.learn(blocks, place.address);
    }
    let status = answer.status();
    if status.is_success() {
      let is_stream = answer
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"text/event-stream"));
      if is_stream {
        return self.listen(letter, answer, place, start).await;
      }
      return self.read(letter, answer, place).await;
    }
    let why = format!("status {status}");
    let is_outside = target.provider.key_file.is_some();
    let address = place.address;
    match status.as_u16() {
      // It is about our key or our config, and none of it is the fault of the client.
      401 | 403 | 404 => {
        let text = "the provider of this model doesn't take our requests";
        Outcome::Provider(Trouble {
          why,
          reply: Some(Reply {
            response: refuse(self.api, StatusCode::BAD_GATEWAY, text),
            place: Some(place),
          }),
        })
      }
      408 | 429 | 500 | 502 | 503 | 504 | 529 => {
        let reply = Some(self.explain(letter, answer, place).await);
        let failed = Trouble { why, reply };
        // All servers of a company count together.
        if is_outside && matches!(status.as_u16(), 429 | 529) {
          return Outcome::Provider(failed);
        }
        Outcome::Server(address, failed)
      }
      _ => {
        // It is the fault of the client, and no model worked for it.
        self.account.counts = false;
        Outcome::Answered(self.explain(letter, answer, place).await)
      }
    }
  }

  /// Why a provider says no, in the words of the API.
  async fn explain(&self, letter: &Letter, came: Response<Body>, place: Place) -> Reply {
    let (head, body) = came.into_parts();
    let whole = read_ahead(body, LARGEST_ERROR).await;
    let whole = whole.ok().and_then(|ahead| ahead.whole);
    let read: Option<Value> = whole
      .as_ref()
      .and_then(|whole| serde_json::from_slice(whole).ok());
    let response = match (read, whole) {
      (Some(read), _) if letter.is_translated => {
        answer(head.status, translate_error(&read).to_string())
      }
      (Some(_), Some(whole)) => answer(head.status, whole),
      _ => refuse(self.api, head.status, "the provider gave no reason"),
    };
    Reply {
      response: with_headers(response, &head.headers),
      place: Some(place),
    }
  }

  /// An answer that comes as a whole.
  async fn read(&mut self, letter: &Letter, came: Response<Body>, place: Place) -> Outcome {
    let address = place.address;
    let (head, body) = came.into_parts();
    let whole = match read_ahead(body, LARGEST_ANSWER).await {
      Ok(ahead) => ahead.whole,
      Err(error) => {
        return Outcome::Server(address, trouble(format!("the answer broke off: {error}")));
      }
    };
    let Some(whole) = whole else {
      return Outcome::Provider(trouble("the answer is too long"));
    };
    let body = if letter.is_translated {
      let Ok(read) = serde_json::from_slice::<Value>(&whole) else {
        return Outcome::Server(address, trouble("the answer is no JSON"));
      };
      self.account.tokens.learn(&read);
      translate_answer(&read, now()).to_string().into()
    } else {
      // Only what is needed is read. Embeddings are very long.
      if let Ok(object) = Object::parse(&whole)
        && let Some(usage) = object.get::<Value>("usage")
      {
        self.account.tokens.learn(&json!({ "usage": usage }));
      }
      whole
    };
    self.account.is_whole = true;
    self.settle();
    Outcome::Answered(Reply {
      response: with_headers(answer(head.status, body), &head.headers),
      place: Some(place),
    })
  }

  /// The request is over for us, although the client still reads.
  fn settle(&mut self) {
    let account = &mut self.account;
    let mut new = crate::account::Account::new(
      Arc::clone(&account.service),
      Arc::clone(&account.report),
      0,
      false,
    );
    new.started = account.started;
    drop(std::mem::replace(account, new));
  }

  /// An answer that comes word by word. The client hears of it when the first one is there.
  async fn listen(
    &mut self,
    letter: &Letter,
    came: Response<Body>,
    place: Place,
    start: Instant,
  ) -> Outcome {
    let address = place.address;
    let (head, mut body) = came.into_parts();
    let translator = letter
      .is_translated
      .then(|| Stream::new(now(), self.wants_usage));
    let hides_usage = !self.wants_usage && matches!(self.api, Api::Chat | Api::Completions);
    let mut heard = Heard::new(translator, hides_usage);
    let first_word = self.account.service.config.first_word;
    let left = first_word.saturating_sub(start.elapsed());
    let wait = async {
      loop {
        let Some(frame) = body.frame().await else {
          return Err("the answer ended before its first word".to_owned());
        };
        let frame = frame.map_err(|error| format!("the answer broke off: {error}"))?;
        if let Some(data) = frame.data_ref()
          && heard.hear(data, &mut self.account)?
        {
          return Ok(());
        }
      }
    };
    match timeout(left, wait).await {
      Ok(Ok(())) => {}
      Ok(Err(why)) => return Outcome::Server(address, trouble(why)),
      Err(_) => return Outcome::Server(address, trouble("no word in time")),
    }
    let mut empty = crate::account::Account::new(
      Arc::clone(&self.account.service),
      Arc::clone(&self.account.report),
      0,
      false,
    );
    std::mem::swap(&mut empty, &mut self.account);
    let told = Telling::new(body, heard, empty).boxed_unsync();
    let mut response = with_headers(Response::new(told), &head.headers);
    let kind = head.headers.get(header::CONTENT_TYPE);
    if let Some(kind) = kind {
      let headers = response.headers_mut();
      headers.insert(header::CONTENT_TYPE, kind.clone());
    }
    Outcome::Answered(Reply {
      response,
      place: Some(place),
    })
  }
}

fn add_key(headers: &mut HeaderMap, is_anthropic: bool, key: Option<Bytes>) -> Result<(), String> {
  let key = key.unwrap_or_default();
  let key = String::from_utf8_lossy(key.trim_ascii()).into_owned();
  let (name, value) = if is_anthropic {
    (HeaderName::from_static("x-api-key"), key)
  } else {
    (header::AUTHORIZATION, format!("Bearer {key}"))
  };
  let value = HeaderValue::from_str(&value);
  let mut value = value.map_err(|_| "the key of the provider can't be in a header")?;
  value.set_sensitive(true);
  headers.insert(name, value);
  Ok(())
}

/// With those of the provider that clients may see.
fn with_headers(mut response: Response<Body>, headers: &HeaderMap) -> Response<Body> {
  for (name, value) in headers {
    if !HIDDEN.contains(&name.as_str()) && *name != header::CONTENT_TYPE {
      response.headers_mut().append(name, value.clone());
    }
  }
  response
}
