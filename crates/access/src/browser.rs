//! What one website may do with another one in the browser of a visitor.

use http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use limentin_config::{Cors, Origin};

const FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// What the answer needs so that a script may read it.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct CorsAnswer {
  /// Whether the browser only asked whether it may. Then there is nothing for the backend to do.
  pub is_question: bool,
  pub headers: HeaderMap,
}

fn list<T: AsRef<str>>(names: &[T]) -> Option<HeaderValue> {
  if names.is_empty() {
    return None;
  }
  let names: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
  HeaderValue::from_str(&names.join(", ")).ok()
}

/// All of it is for browsers. Others ignore it, so it never protects the backend from them.
#[must_use]
pub fn cors(rules: &Cors, method: &Method, asked: &HeaderMap) -> CorsAnswer {
  let wants = asked.get(header::ACCESS_CONTROL_REQUEST_METHOD);
  let origin = asked.get(header::ORIGIN);
  let is_question = *method == Method::OPTIONS && origin.is_some() && wants.is_some();
  let mut headers = HeaderMap::new();
  let is_for_all = rules.origins.contains(&Origin::Any);
  if !is_for_all {
    // A cache must not give the answer for one website to another.
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
  }
  let allowed = origin.filter(|origin| {
    let text = origin.to_str().unwrap_or_default();
    rules.origins.iter().any(|one| one.is(text))
  });
  let Some(origin) = allowed else {
    return CorsAnswer {
      is_question,
      headers,
    };
  };
  let named = if is_for_all {
    HeaderValue::from_static("*")
  } else {
    origin.clone()
  };
  headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, named);
  if rules.credentials {
    let yes = HeaderValue::from_static("true");
    headers.insert(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, yes);
  }
  let mut add = |name: HeaderName, value: Option<HeaderValue>| {
    if let Some(value) = value {
      headers.insert(name, value);
    }
  };
  if is_question {
    add(header::ACCESS_CONTROL_ALLOW_METHODS, list(&rules.methods));
    add(header::ACCESS_CONTROL_ALLOW_HEADERS, list(&rules.headers));
    let seconds = HeaderValue::from(rules.remember.as_secs());
    add(header::ACCESS_CONTROL_MAX_AGE, Some(seconds));
  } else {
    add(header::ACCESS_CONTROL_EXPOSE_HEADERS, list(&rules.shows));
  }
  CorsAnswer {
    is_question,
    headers,
  }
}

/// Whether a request may change something. Browsers say where one comes from, and nothing else can
/// carry the cookies of a visitor along, so no form needs a secret value in it.
#[must_use]
pub fn is_from_here(
  method: &Method,
  headers: &HeaderMap,
  opens_websocket: bool,
  trusted: &[Origin],
) -> bool {
  // A WebSocket sends cookies along too, and any website may open one.
  if method.is_safe() && !opens_websocket {
    return true;
  }
  let origin = headers.get(header::ORIGIN);
  let origin = origin.map(|origin| origin.to_str().unwrap_or("null"));
  let is_trusted = || origin.is_some_and(|origin| trusted.iter().any(|one| one.is(origin)));
  match headers.get(FETCH_SITE).map(HeaderValue::as_bytes) {
    Some(b"same-origin" | b"none") => true,
    Some(_) => is_trusted(),
    // An old browser, or no browser at all.
    None => match origin {
      None => true,
      Some(origin) => {
        let host = origin.split_once("://").map(|(_, host)| host);
        let own = headers.get(header::HOST);
        let own = own.and_then(|own| own.to_str().ok());
        let is_same = own.is_some_and(|own| Some(own.to_ascii_lowercase()).as_deref() == host);
        is_same || is_trusted()
      }
    },
  }
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use super::*;

  fn headers(all: &[(&'static str, &'static str)]) -> HeaderMap {
    let all = all.iter();
    all
      .map(|(name, value)| {
        let name = HeaderName::from_static(name);
        (name, HeaderValue::from_static(value))
      })
      .collect()
  }

  fn rules(origin: Origin) -> Cors {
    Cors {
      origins: vec![origin],
      methods: vec![Method::GET, Method::PUT],
      headers: vec![header::CONTENT_TYPE],
      shows: vec![header::ETAG],
      credentials: false,
      remember: Duration::from_secs(60),
    }
  }

  #[test]
  fn a_website_reads_only_what_it_may() {
    let mut rules = rules(Origin::Exact("https://app.test".to_owned()));
    rules.credentials = true;
    let good = cors(
      &rules,
      &Method::GET,
      &headers(&[("origin", "https://app.test")]),
    );
    assert!(!good.is_question);
    assert_eq!(
      good.headers["access-control-allow-origin"],
      "https://app.test"
    );
    assert_eq!(good.headers["access-control-allow-credentials"], "true");
    assert_eq!(good.headers["access-control-expose-headers"], "etag");
    assert_eq!(good.headers["vary"], "Origin");
    for other in ["https://evil.test", "https://app.test.evil.test", "null"] {
      let answer = cors(&rules, &Method::GET, &headers(&[("origin", other)]));
      assert_eq!(answer.headers, headers(&[("vary", "Origin")]), "{other}");
    }
  }

  #[test]
  fn answers_the_question_of_a_browser() {
    let rules = rules(Origin::Any);
    let asked = headers(&[
      ("origin", "https://a.test"),
      ("access-control-request-method", "PUT"),
    ]);
    let answer = cors(&rules, &Method::OPTIONS, &asked);
    assert!(answer.is_question);
    assert_eq!(answer.headers["access-control-allow-origin"], "*");
    assert_eq!(answer.headers["access-control-allow-methods"], "GET, PUT");
    assert_eq!(
      answer.headers["access-control-allow-headers"],
      "content-type"
    );
    assert_eq!(answer.headers["access-control-max-age"], "60");
    // Somebody who really wants to know the options.
    assert!(!cors(&rules, &Method::OPTIONS, &headers(&[])).is_question);
  }

  #[test]
  fn forms_of_other_websites_change_nothing() {
    let trusted = [Origin::Exact("https://pay.test".to_owned())];
    let may = |method: Method, all: &[(&'static str, &'static str)]| {
      let mut all = headers(all);
      all.insert(header::HOST, HeaderValue::from_static("Shop.test"));
      is_from_here(&method, &all, false, &trusted)
    };
    let cross = ("sec-fetch-site", "cross-site");
    assert!(may(Method::GET, &[cross]));
    assert!(!may(Method::POST, &[cross]));
    assert!(!may(
      Method::POST,
      &[cross, ("origin", "https://evil.test")]
    ));
    assert!(may(Method::POST, &[cross, ("origin", "https://pay.test")]));
    assert!(!may(Method::POST, &[("sec-fetch-site", "same-site")]));
    assert!(may(Method::DELETE, &[("sec-fetch-site", "same-origin")]));
    assert!(may(Method::POST, &[("sec-fetch-site", "none")]));
    // Old browsers only say where they are.
    assert!(may(Method::POST, &[("origin", "https://shop.test")]));
    assert!(!may(Method::POST, &[("origin", "https://evil.test")]));
    assert!(!may(Method::POST, &[("origin", "null")]));
    // Programs say nothing, and have no cookies of anybody.
    assert!(may(Method::POST, &[]));
    let evil = headers(&[cross, ("origin", "https://evil.test")]);
    assert!(!is_from_here(&Method::GET, &evil, true, &trusted));
  }
}
