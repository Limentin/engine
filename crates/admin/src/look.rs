//! Questions about requests: what would become of one, and what others look like as they come.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use http::{HeaderMap, HeaderName, HeaderValue};
use limentin_config::Condition;
use limentin_proxy::{Gateway, Question};
use serde::Deserialize;
use tokio::time::{Instant, timeout_at};

const MOST_CAPTURED: usize = 1000;
const LONGEST_CAPTURE: u64 = 600;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Explain {
  #[serde(default = "get")]
  method: String,
  url: String,
  #[serde(default)]
  headers: BTreeMap<String, String>,
  client: Option<IpAddr>,
}

fn get() -> String {
  "GET".to_owned()
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Capture {
  when: Option<String>,
  count: usize,
  seconds: u64,
  bodies: bool,
}

impl Default for Capture {
  fn default() -> Self {
    Self {
      when: None,
      count: 1,
      seconds: 30,
      bodies: false,
    }
  }
}

pub fn explain(gateway: &Gateway, asked: Explain) -> Result<String, String> {
  let mut headers = HeaderMap::new();
  for (name, value) in &asked.headers {
    let header = name
      .parse::<HeaderName>()
      .ok()
      .zip(HeaderValue::from_str(value).ok());
    let (name, value) = header.ok_or_else(|| format!("{name}: {value} is no header"))?;
    headers.append(name, value);
  }
  let question = Question {
    method: asked
      .method
      .parse()
      .map_err(|_| format!("{:?} is no method", asked.method))?,
    url: asked
      .url
      .parse()
      .map_err(|error| format!("{}: {error}", asked.url))?,
    headers,
    client: asked.client,
  };
  gateway
    .explain(question)
    .map(|lines| lines.join("\n") + "\n")
}

/// Waits until enough requests came, or the time is over. One request in JSON for each line.
pub async fn capture(gateway: &Gateway, asked: Capture) -> Result<String, String> {
  if !(1..=MOST_CAPTURED).contains(&asked.count) || !(1..=LONGEST_CAPTURE).contains(&asked.seconds)
  {
    return Err(format!(
      "count is from 1 to {MOST_CAPTURED}, seconds from 1 to {LONGEST_CAPTURE}"
    ));
  }
  let when = asked.when.as_deref().map(Condition::parse).transpose();
  let when = when.map_err(|error| format!("when: {error}"))?;
  let end = Instant::now() + Duration::from_secs(asked.seconds);
  let mut requests = gateway.capture(when, asked.count, asked.bodies);
  let mut lines = String::new();
  while let Ok(Some(line)) = timeout_at(end, requests.recv()).await {
    lines.push_str(&line);
    lines.push('\n');
  }
  Ok(lines)
}
