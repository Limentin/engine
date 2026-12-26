use std::time::{SystemTime, UNIX_EPOCH};

use http::{HeaderMap, HeaderValue};
use limentin_config::Share;
use serde_json::{Value, json};

/// Which trace a request belongs to, as the header `traceparent` says it.
/// <https://www.w3.org/TR/trace-context/>
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceContext {
  pub trace: u128,
  /// The step that the next one belongs to. Zero for none.
  pub span: u64,
  /// Whether somebody wants to see it.
  pub sampled: bool,
}

impl TraceContext {
  /// Goes on with the trace of a client, or starts one. Only somebody we trust can decide whether a
  /// trace is kept, or any client could fill the store.
  #[must_use]
  pub fn of(headers: &HeaderMap, trusted: bool, share: Share) -> Self {
    let sent = headers
      .get("traceparent")
      .and_then(|value| value.to_str().ok())
      .and_then(parse);
    if let Some(sent) = sent
      && trusted
    {
      return sent;
    }
    Self {
      trace: sent.map_or_else(|| fastrand::u128(1..), |sent| sent.trace),
      span: sent.map_or(0, |sent| sent.span),
      sampled: share >= Share::ALL || fastrand::u32(..Share::ALL.0) < share.0,
    }
  }

  /// The next step.
  #[must_use]
  pub fn child(self) -> Self {
    Self {
      span: fastrand::u64(1..),
      ..self
    }
  }

  #[must_use]
  pub fn header(self) -> Option<HeaderValue> {
    let flags = u8::from(self.sampled);
    HeaderValue::from_str(&format!(
      "00-{:032x}-{:016x}-{flags:02x}",
      self.trace, self.span
    ))
    .ok()
  }
}

fn parse(text: &str) -> Option<TraceContext> {
  let mut parts = text.trim().split('-');
  let (version, trace, span, flags) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
  let is_hex = |text: &str, length| {
    let good = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    text.len() == length && text.bytes().all(good)
  };
  if !is_hex(version, 2) || !is_hex(trace, 32) || !is_hex(span, 16) || !is_hex(flags, 2) {
    return None;
  }
  // Later versions may add something, version 0 may not.
  if version == "ff" || (version == "00" && parts.next().is_some()) {
    return None;
  }
  let context = TraceContext {
    trace: u128::from_str_radix(trace, 16).ok()?,
    span: u64::from_str_radix(span, 16).ok()?,
    sampled: u8::from_str_radix(flags, 16).ok()? & 1 == 1,
  };
  (context.trace != 0 && context.span != 0).then_some(context)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
  /// The gateway answers somebody.
  Server,
  /// The gateway asks somebody.
  Client,
}

/// One step of a trace.
#[derive(Clone, Debug)]
pub struct Span {
  pub context: TraceContext,
  pub parent: u64,
  pub kind: Kind,
  pub name: String,
  pub start: SystemTime,
  pub end: SystemTime,
  pub is_error: bool,
  /// Names as OpenTelemetry has them, such as `http.request.method`.
  pub facts: Vec<(&'static str, Fact)>,
}

#[derive(Clone, Debug)]
pub enum Fact {
  Text(String),
  Number(i64),
}

impl From<String> for Fact {
  fn from(text: String) -> Self {
    Self::Text(text)
  }
}

impl From<u16> for Fact {
  fn from(number: u16) -> Self {
    Self::Number(number.into())
  }
}

/// The spans as OTLP wants them, in JSON.
/// <https://opentelemetry.io/docs/specs/otlp/#otlphttp>
#[must_use]
pub fn export(service: &str, spans: &[Span]) -> String {
  let time = |time: SystemTime| {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    since.as_nanos().to_string()
  };
  let fact = |name: &str, fact: &Fact| {
    let value = match fact {
      Fact::Text(text) => json!({ "stringValue": text }),
      Fact::Number(number) => json!({ "intValue": number.to_string() }),
    };
    json!({ "key": name, "value": value })
  };
  let span = |span: &Span| {
    let facts: Vec<Value> = span
      .facts
      .iter()
      .map(|(name, value)| fact(name, value))
      .collect();
    let mut json = json!({
      "traceId": format!("{:032x}", span.context.trace),
      "spanId": format!("{:016x}", span.context.span),
      "name": span.name,
      "kind": if span.kind == Kind::Server { 2 } else { 3 },
      "startTimeUnixNano": time(span.start),
      "endTimeUnixNano": time(span.end),
      "attributes": facts,
      "status": if span.is_error { json!({ "code": 2 }) } else { json!({}) },
    });
    if span.parent != 0
      && let Some(json) = json.as_object_mut()
    {
      let parent = format!("{:016x}", span.parent);
      json.insert("parentSpanId".to_owned(), parent.into());
    }
    json
  };
  let spans: Vec<Value> = spans.iter().map(span).collect();
  let name = fact("service.name", &Fact::Text(service.to_owned()));
  json!({
    "resourceSpans": [{
      "resource": { "attributes": [name] },
      "scopeSpans": [{ "scope": { "name": "limentin" }, "spans": spans }],
    }]
  })
  .to_string()
}

#[cfg(test)]
mod tests {
  use super::*;

  const SENT: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";

  fn of(header: &'static str, trusted: bool, share: u32) -> TraceContext {
    let mut headers = HeaderMap::new();
    headers.insert("traceparent", HeaderValue::from_static(header));
    TraceContext::of(&headers, trusted, Share(share))
  }

  #[test]
  fn goes_on_with_a_trace() {
    let trusted = of(SENT, true, 0);
    assert!(trusted.sampled);
    assert_eq!(trusted.header().expect("a header"), SENT);
    let stranger = of(SENT, false, 0);
    assert_eq!((stranger.trace, stranger.sampled), (trusted.trace, false));
    let child = trusted.child();
    assert!(child.trace == trusted.trace && child.span != trusted.span);
  }

  #[test]
  fn starts_again_when_the_header_makes_no_sense() {
    for bad in [
      "",
      "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331",
      "00-00000000000000000000000000000000-b7ad6b7169203331-01",
      "00-0AF7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
      "ff-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
      "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01-x",
      "00-0af7651916cd43dd8448eb211c80319-+b7ad6b7169203331-01",
    ] {
      let new = of(bad, true, 10_000);
      assert!(new.sampled && new.span == 0 && new.trace != 0, "{bad}");
    }
    assert_eq!(
      of(
        "01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01-x",
        true,
        0
      )
      .span,
      0xb7ad_6b71_6920_3331
    );
  }

  #[test]
  fn exports_what_collectors_read() {
    let start = UNIX_EPOCH + std::time::Duration::from_nanos(1_700_000_000_000_000_001);
    let span = Span {
      context: parse(SENT).expect("a context"),
      parent: 1,
      kind: Kind::Server,
      name: "GET".to_owned(),
      start,
      end: start,
      is_error: true,
      facts: vec![("http.response.status_code", 502.into())],
    };
    let json: Value = serde_json::from_str(&export("edge", &[span])).expect("JSON");
    let span = &json["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(span["traceId"], "0af7651916cd43dd8448eb211c80319c");
    assert_eq!(span["parentSpanId"], "0000000000000001");
    assert_eq!(span["startTimeUnixNano"], "1700000000000000001");
    assert_eq!(span["attributes"][0]["value"]["intValue"], "502");
    assert_eq!(span["status"]["code"], 2);
    let service = &json["resourceSpans"][0]["resource"]["attributes"][0];
    assert_eq!(service["value"]["stringValue"], "edge");
  }
}
