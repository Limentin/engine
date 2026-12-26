//! Asking a service over HTTP instead of running a plugin.

use std::collections::BTreeMap;
use std::pin::Pin;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use limentin_config::{Plugin as Config, PluginService};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::body::{read_whole, whole};
use crate::host::{Steps, from_headers, to_headers};
use crate::{Caller, Done, Failed, Message, Next};

/// Changes when an old service could no longer understand us.
const VERSION: u32 = 1;
/// The longest thing that a service may say.
const LONGEST: usize = 16 * 1024 * 1024;

pub struct Service {
  config: PluginService,
}

type Headers = Vec<(String, String)>;

#[derive(Serialize)]
struct Question<'a> {
  version: u32,
  step: &'static str,
  settings: &'a serde_json::value::RawValue,
  facts: BTreeMap<&'a str, &'a str>,
  method: &'a str,
  path: &'a str,
  #[serde(skip_serializing_if = "Option::is_none")]
  status: Option<u16>,
  headers: Headers,
  /// In base64.
  #[serde(skip_serializing_if = "Option::is_none")]
  body: Option<String>,
}

/// Everything that isn't there stays as it is.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Said {
  method: Option<String>,
  path: Option<String>,
  status: Option<u16>,
  set_headers: BTreeMap<String, String>,
  remove_headers: Vec<String>,
  body: Option<String>,
  answer: Option<Answer>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
  status: u16,
  #[serde(default)]
  headers: Headers,
  #[serde(default)]
  body: String,
}

impl Service {
  pub fn new(config: &PluginService) -> Self {
    Self {
      config: config.clone(),
    }
  }

  pub fn steps(&self) -> Steps {
    let only = |is_wanted: bool, step| if is_wanted { step } else { Steps::empty() };
    only(self.config.on_request, Steps::REQUEST) | only(self.config.on_answer, Steps::ANSWER)
  }

  /// In a box, because the compiler can't follow all its lifetimes through the futures around it.
  pub fn ask<'a>(
    &'a self,
    config: &'a Config,
    caller: &'a dyn Caller,
    is_answer: bool,
    message: Message,
    facts: &'a [(String, String)],
  ) -> Pin<Box<dyn Future<Output = Done> + Send + 'a>> {
    Box::pin(self.ask_now(config, caller, is_answer, message, facts))
  }

  async fn ask_now(
    &self,
    config: &Config,
    caller: &dyn Caller,
    is_answer: bool,
    mut message: Message,
    facts: &[(String, String)],
  ) -> Done {
    let ask = self.try_ask(config, caller, is_answer, &mut message, facts);
    let next = timeout(config.wait, ask).await;
    let next = next.unwrap_or_else(|_| Err("nobody answered in time".to_owned()));
    Done {
      message: Some(message),
      next: next.map_err(Failed),
    }
  }

  async fn try_ask(
    &self,
    config: &Config,
    caller: &dyn Caller,
    is_answer: bool,
    message: &mut Message,
    facts: &[(String, String)],
  ) -> Result<Next, String> {
    let body = if self.config.body == 0 {
      None
    } else {
      let (bytes, _) = read_whole(&mut message.body, self.config.body).await?;
      Some(BASE64_STANDARD.encode(bytes))
    };
    let settings = serde_json::from_str(&config.settings);
    let question = Question {
      version: VERSION,
      step: if is_answer { "answer" } else { "request" },
      settings: settings.map_err(|error| error.to_string())?,
      facts: facts
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect(),
      method: message.method.as_str(),
      path: &message.path,
      status: message.status.map(|status| status.as_u16()),
      headers: to_headers(&message.headers)
        .into_iter()
        .map(|(name, value)| (name, String::from_utf8_lossy(&value).into_owned()))
        .collect(),
      body,
    };
    let question = serde_json::to_vec(&question).map_err(|error| error.to_string())?;
    let request = Request::builder()
      .method(Method::POST)
      .uri(&self.config.path)
      .header(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
      )
      .body(question.into())
      .map_err(|error| error.to_string())?;
    let said = caller.call(&self.config.pool, request, LONGEST).await?;
    match said.status() {
      StatusCode::NO_CONTENT => Ok(Next::GoOn),
      StatusCode::OK => {
        let said = serde_json::from_slice(said.body());
        said
          .map_err(|error| format!("it answered something else than it should: {error}"))
          .and_then(|said| apply(said, message))
      }
      other => Err(format!("it answered with status {other}")),
    }
  }
}

/// All of what a service said, or an error and nothing.
fn apply(said: Said, message: &mut Message) -> Result<Next, String> {
  let decode = |text: &str| {
    let bytes = BASE64_STANDARD.decode(text);
    bytes.map_err(|_| "a body has to be in base64".to_owned())
  };
  let status = |code| crate::host::status(code);
  if let Some(answer) = said.answer {
    let headers = answer.headers.into_iter();
    let headers = headers.map(|(name, value)| (name, value.into_bytes()));
    let mut response = Response::new(Bytes::from(decode(&answer.body)?));
    *response.status_mut() = status(answer.status)?;
    *response.headers_mut() = from_headers(headers.collect())?;
    return Ok(Next::Answer(response));
  }
  if message.status.is_some() && (said.method.is_some() || said.path.is_some()) {
    return Err("the request is gone already".to_owned());
  }
  if message.status.is_none() && said.status.is_some() {
    return Err("a request has no status".to_owned());
  }
  let method = said
    .method
    .map(|method| Method::from_bytes(method.as_bytes()));
  let method = method.transpose().map_err(|error| error.to_string())?;
  let new_status = said.status.map(status).transpose()?;
  let is_path = |path: &String| path.starts_with('/') && path.bytes().all(|b| b.is_ascii_graphic());
  if said.path.as_ref().is_some_and(|path| !is_path(path)) {
    return Err(format!("{:?} is not a path", said.path.unwrap_or_default()));
  }
  let headers = said.set_headers.into_iter();
  let headers = headers.map(|(name, value)| (name, value.into_bytes()));
  let headers = from_headers(headers.collect())?;
  let body = said.body.as_deref().map(decode).transpose()?;
  for name in &said.remove_headers {
    message.headers.remove(name);
  }
  for (name, value) in &headers {
    message.headers.insert(name, value.clone());
  }
  if let Some(method) = method {
    message.method = method;
  }
  if let Some(path) = said.path {
    message.path = path;
  }
  if new_status.is_some() {
    message.status = new_status;
  }
  if let Some(body) = body {
    message.body = whole(body.into(), http::HeaderMap::new());
    message.has_new_body = true;
  }
  Ok(Next::GoOn)
}

#[cfg(test)]
mod tests {
  use http::HeaderMap;
  use http_body_util::BodyExt;

  use super::*;

  fn message(status: Option<StatusCode>) -> Message {
    let mut headers = HeaderMap::new();
    headers.insert("a", HeaderValue::from_static("1"));
    Message {
      method: Method::GET,
      path: "/old".to_owned(),
      status,
      headers,
      body: whole(Bytes::new(), HeaderMap::new()),
      pool: None,
      has_new_body: false,
    }
  }

  fn said(text: &str, message: &mut Message) -> Result<Next, String> {
    let said = serde_json::from_str(text).map_err(|error| error.to_string());
    said.and_then(|said| apply(said, message))
  }

  #[tokio::test]
  async fn changes_what_the_service_says() {
    let mut one = message(None);
    let text = r#"{"path":"/new?x=1","method":"POST","set_headers":{"b":"2"},
      "remove_headers":["a"],"body":"aGk="}"#;
    assert!(matches!(said(text, &mut one), Ok(Next::GoOn)));
    assert_eq!((one.path.as_str(), one.method), ("/new?x=1", Method::POST));
    assert_eq!(one.headers.len(), 1);
    assert!(one.headers.contains_key("b") && one.has_new_body);
    let body = one.body.collect().await.expect("a body").to_bytes();
    assert_eq!(body, "hi");
    let mut one = message(None);
    let text = r#"{"answer":{"status":403,"headers":[["c","3"]],"body":"bm8="}}"#;
    let Ok(Next::Answer(answer)) = said(text, &mut one) else {
      panic!("no answer");
    };
    assert_eq!(answer.status(), StatusCode::FORBIDDEN);
    assert_eq!(answer.body(), "no");
  }

  #[test]
  fn refuses_what_makes_no_sense() {
    for (text, status) in [
      (r#"{"path":"new"}"#, None),
      (r#"{"path":"/a b"}"#, None),
      (r#"{"path":"/new"}"#, Some(StatusCode::OK)),
      (r#"{"status":200}"#, None),
      (r#"{"status":99}"#, Some(StatusCode::OK)),
      (r#"{"body":"?"}"#, None),
      (r#"{"set_headers":{"a b":"1"}}"#, None),
      (r#"{"other":1}"#, None),
    ] {
      let mut one = message(status);
      assert!(said(text, &mut one).is_err(), "{text}");
      assert_eq!(one.path, "/old");
    }
  }
}
