use std::pin::Pin;
use std::sync::Arc;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use bytes::Bytes;
use http::{Method, Request, Response, Uri, header};
use serde_json::Value;

/// The answer to a question that the gateway asks for itself.
pub type Asking = Pin<Box<dyn Future<Output = Result<Response<Bytes>, String>> + Send>>;

/// How this crate asks identity providers. It follows no redirects, and has limits for the time
/// and the length of an answer.
pub trait Web: Send + Sync {
  fn ask(&self, request: Request<Bytes>) -> Asking;
}

pub type AnyWeb = Arc<dyn Web>;

/// `a=b&c=d%20e`
#[must_use]
pub fn as_query<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
  let pairs = pairs.into_iter();
  let pairs = pairs.map(|(name, value)| format!("{}={}", encode(name), encode(value)));
  pairs.collect::<Vec<_>>().join("&")
}

#[must_use]
pub fn encode(text: &str) -> String {
  let mut out = String::with_capacity(text.len());
  for byte in text.bytes() {
    if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
      out.push(char::from(byte));
    } else {
      out.push_str(&format!("%{byte:02X}"));
    }
  }
  out
}

/// One value of a query or a form. `None` if it isn't there, or twice.
#[must_use]
pub fn value_of(query: &str, wanted: &str) -> Option<String> {
  let pairs = query.split('&').filter_map(|pair| pair.split_once('='));
  let mut values = pairs.filter(|(name, _)| decode(name).as_deref() == Some(wanted));
  let (_, value) = values.next()?;
  if values.next().is_some() {
    return None;
  }
  decode(value)
}

fn decode(text: &str) -> Option<String> {
  let text = text.replace('+', " ");
  let mut parts = text.split('%');
  let mut bytes = parts.next()?.as_bytes().to_vec();
  for part in parts {
    let (code, rest) = part.split_at_checked(2)?;
    bytes.push(u8::from_str_radix(code, 16).ok()?);
    bytes.extend_from_slice(rest.as_bytes());
  }
  String::from_utf8(bytes).ok()
}

/// Who asks for a token.
#[derive(Clone, Copy)]
pub struct ClientName<'a> {
  pub id: &'a str,
  pub secret: Option<&'a str>,
  /// The secret goes into the form, because the provider can't read it in a header.
  pub in_form: bool,
}

/// Asks an address that hands out tokens.
///
/// # Errors
/// `Err` when nobody answered in a way that means something. `Ok(Err)` when the answer is no.
pub async fn ask_for_token(
  web: &AnyWeb,
  address: &Uri,
  client: ClientName<'_>,
  form: &[(&str, &str)],
) -> Result<Result<Value, String>, String> {
  let mut form = form.to_vec();
  let mut request = Request::builder()
    .method(Method::POST)
    .uri(address)
    .header(header::ACCEPT, "application/json")
    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
  match client.secret {
    Some(secret) if !client.in_form => {
      let both = format!("{}:{}", encode(client.id), encode(secret));
      let both = format!("Basic {}", BASE64_STANDARD.encode(both));
      request = request.header(header::AUTHORIZATION, both);
    }
    secret => {
      form.push(("client_id", client.id));
      form.extend(secret.map(|secret| ("client_secret", secret)));
    }
  }
  let request = request.body(as_query(form).into());
  let answer = web.ask(request.map_err(|error| error.to_string())?).await?;
  let status = answer.status();
  let value: Option<Value> = serde_json::from_slice(answer.body()).ok();
  if status.is_success() {
    return match value {
      Some(value) if value.is_object() => Ok(Ok(value)),
      _ => Err(format!("{address}: its answer is no JSON")),
    };
  }
  let error = value.as_ref().and_then(|value| value.get("error"));
  match error.and_then(Value::as_str) {
    Some(error) if status.is_client_error() => Ok(Err(plain(error))),
    _ => Err(format!("{address}: status {}", status.as_u16())),
  }
}

/// A word from elsewhere, safe to show.
#[must_use]
pub fn plain(text: &str) -> String {
  let is_plain = |letter: &char| letter.is_ascii_alphanumeric() || "-_. ".contains(*letter);
  text.chars().filter(is_plain).take(100).collect()
}

/// # Errors
/// When there is no answer, or it isn't JSON.
pub async fn read_json(web: &AnyWeb, address: &Uri, token: Option<&str>) -> Result<Value, String> {
  let mut request = Request::get(address).header(header::ACCEPT, "application/json");
  if let Some(token) = token {
    request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
  }
  let request = request.body(Bytes::new());
  let answer = web.ask(request.map_err(|error| error.to_string())?).await?;
  if !answer.status().is_success() {
    return Err(format!("{address}: status {}", answer.status().as_u16()));
  }
  serde_json::from_slice(answer.body()).map_err(|_| format!("{address}: its answer is no JSON"))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reads_a_form_and_writes_one() {
    let form = as_query([("a b", "1&2"), ("c", "é+")]);
    assert_eq!(form, "a%20b=1%262&c=%C3%A9%2B");
    assert_eq!(value_of(&form, "a b").as_deref(), Some("1&2"));
    assert_eq!(value_of(&form, "c").as_deref(), Some("é+"));
    assert_eq!(value_of("x=a+b", "x").as_deref(), Some("a b"));
    for (query, why) in [
      ("x=1&x=2", "twice"),
      ("y=1", "missing"),
      ("x=%zz", "broken"),
    ] {
      assert_eq!(value_of(query, "x"), None, "{why}");
    }
  }
}
