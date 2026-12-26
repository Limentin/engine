use http::{HeaderMap, HeaderValue, Response, StatusCode, Version, header};
use http_body::Body as _;
use limentin_config::CookieChange;
use limentin_http::{Body, full, grpc_refusal, remove_connection_headers};
use limentin_upstream::Taken;
use tokio::sync::oneshot;

use crate::session::Over;

/// Why the gateway answers itself.
#[derive(Clone, Debug)]
pub struct Failure {
  pub status: StatusCode,
  pub text: String,
  /// Such as what the client has to do to get in.
  pub headers: HeaderMap,
}

impl Failure {
  pub fn new(status: StatusCode, text: impl Into<String>) -> Self {
    Self {
      status,
      text: text.into(),
      headers: HeaderMap::new(),
    }
  }

  pub fn bad_request(text: impl Into<String>) -> Self {
    Self::new(StatusCode::BAD_REQUEST, text)
  }

  pub fn into_reply(self, grpc: bool) -> Reply {
    let mut response = if grpc {
      grpc_refusal(self.status, &self.text)
    } else {
      own_answer(self.status, &self.text)
    };
    response.headers_mut().extend(self.headers);
    Reply {
      status: self.status,
      ..Reply::own(response)
    }
  }
}

/// An answer on its way to the rules about answers.
pub struct Reply {
  pub response: Response<Body>,
  /// What rules see. gRPC has its own statuses, and then the one of HTTP is always 200.
  pub status: StatusCode,
  pub from: Option<From>,
  /// It belongs to a WebSocket or a `WebTransport` session now, and no rule may touch it.
  pub switched: bool,
  /// Ends with it. A session says what it was.
  pub lives: Option<oneshot::Receiver<Over>>,
}

/// The server that answered.
pub struct From {
  /// Nothing if the answer comes from the cache.
  pub server: Option<String>,
  /// What it may call itself: `host:port` of the config, and its address.
  pub names: Vec<String>,
}

impl From {
  pub fn of(taken: &Taken) -> Self {
    let server = taken.server();
    let port = server.address.port();
    Self {
      server: Some(taken.label().to_owned()),
      names: vec![
        format!("{}:{port}", server.host),
        server.address.to_string(),
      ],
    }
  }
}

impl Reply {
  /// Takes off what was only between us and the backend.
  pub fn from_backend(response: Response<Body>, from: From) -> Self {
    Self {
      status: response.status(),
      response: Self::clean(response),
      from: Some(from),
      switched: false,
      lives: None,
    }
  }

  pub fn clean(mut response: Response<Body>) -> Response<Body> {
    remove_connection_headers(response.headers_mut());
    *response.version_mut() = Version::HTTP_11;
    response.extensions_mut().clear();
    response
  }

  /// An answer of the gateway itself.
  pub fn own(response: Response<Body>) -> Self {
    Self {
      status: response.status(),
      response,
      from: None,
      switched: false,
      lives: None,
    }
  }
}

pub fn plain_answer(text: String) -> Response<Body> {
  Response::new(full(text))
}

fn own_answer(status: StatusCode, text: &str) -> Response<Body> {
  let mut response = Response::new(full(format!("{text}\n")));
  *response.status_mut() = status;
  let headers = response.headers_mut();
  headers.insert(
    header::CONTENT_TYPE,
    HeaderValue::from_static("text/plain; charset=utf-8"),
  );
  if status == StatusCode::BAD_REQUEST {
    // Whatever follows a request we don't understand isn't read as another request.
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
  }
  response
}

/// Takes the body out of an answer that can't have one, and only says how long it would be.
pub fn without_body(response: Response<Body>) -> Response<Body> {
  let length = response.body().size_hint().exact();
  let mut response = response.map(|_| full(""));
  let is_head = !matches!(
    response.status(),
    StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
  );
  if let Some(length) = length.filter(|_| is_head) {
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
  }
  response
}

/// A `Location` that leads to the gateway instead of the backend, whose address no client knows.
/// `prefix` is what the gateway took off the path. `None` if it is fine as it is.
pub fn fix_location(location: &str, names: &[&str], prefix: &str) -> Option<String> {
  let scheme = ["http://", "https://"].into_iter().find(|scheme| {
    let start = location.get(..scheme.len());
    start.is_some_and(|start| start.eq_ignore_ascii_case(scheme))
  });
  let path = match scheme {
    None if location.starts_with('/') && !location.starts_with("//") => location,
    None => return None,
    Some(scheme) => {
      let rest = location.get(scheme.len()..)?;
      let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
      let (host, path) = rest.split_at_checked(end)?;
      let port = if scheme == "http://" { ":80" } else { ":443" };
      let same = |name: &&str| {
        let short = name.strip_suffix(port).unwrap_or(name);
        host.eq_ignore_ascii_case(name) || host.eq_ignore_ascii_case(short)
      };
      if !names.iter().any(same) {
        return None;
      }
      path
    }
  };
  // Two slashes at the start would name another host.
  let path = path.trim_start_matches('/');
  let prefix = prefix.trim_end_matches('/');
  let fixed = format!("{prefix}/{path}");
  (fixed != location).then_some(fixed)
}

/// Changes the cookies that an answer sets.
pub fn change_cookies(headers: &mut HeaderMap, change: &CookieChange) {
  let old: Vec<HeaderValue> = headers
    .get_all(header::SET_COOKIE)
    .iter()
    .cloned()
    .collect();
  headers.remove(header::SET_COOKIE);
  for cookie in old {
    let changed = cookie.to_str().ok().map(|text| change_cookie(text, change));
    let changed = changed.and_then(|text| HeaderValue::from_str(&text).ok());
    headers.append(header::SET_COOKIE, changed.unwrap_or(cookie));
  }
}

fn change_cookie(cookie: &str, change: &CookieChange) -> String {
  let mut parts = cookie.split(';').map(str::trim);
  let mut changed = parts.next().unwrap_or_default().to_owned();
  let is_replaced = |part: &&str| {
    let name = part.split('=').next().unwrap_or_default().trim();
    let is = |other: &str| name.eq_ignore_ascii_case(other);
    (is("domain") && change.domain.is_some())
      || (is("path") && change.path.is_some())
      || (is("secure") && change.secure)
      || (is("httponly") && change.http_only)
      || (is("samesite") && change.same_site.is_some())
  };
  let mut add = |part: &str| {
    changed.push_str("; ");
    changed.push_str(part);
  };
  for part in parts.filter(|part| !part.is_empty() && !is_replaced(part)) {
    add(part);
  }
  if let Some(domain) = change.domain.as_ref().filter(|domain| !domain.is_empty()) {
    add(&format!("Domain={domain}"));
  }
  if let Some(path) = &change.path {
    add(&format!("Path={path}"));
  }
  if change.secure {
    add("Secure");
  }
  if change.http_only {
    add("HttpOnly");
  }
  if let Some(same_site) = &change.same_site {
    add(&format!("SameSite={same_site}"));
  }
  changed
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn redirects_of_the_backend_stay_with_the_gateway() {
    let names = ["app.internal:80", "10.0.0.1:80", "shop.example.com"];
    for (location, prefix, wanted) in [
      ("http://app.internal/login?a=1#b", "", Some("/login?a=1#b")),
      ("http://10.0.0.1:80/x", "/app", Some("/app/x")),
      ("HTTP://Shop.example.com", "", Some("/")),
      ("http://app.internal//evil.com", "", Some("/evil.com")),
      ("/login", "/app", Some("/app/login")),
      ("/login", "", None),
      ("https://app.internal/x", "", None),
      ("https://other.com/x", "/app", None),
      ("http://app.internal.evil.com/", "", None),
      ("//other.com/x", "/app", None),
      ("login", "/app", None),
    ] {
      let fixed = fix_location(location, &names, prefix);
      assert_eq!(fixed.as_deref(), wanted, "{location}");
    }
  }

  #[test]
  fn cookies_get_what_the_rule_says() {
    let change = CookieChange {
      domain: Some(String::new()),
      path: Some("/app".to_owned()),
      secure: true,
      http_only: false,
      same_site: Some("Lax".to_owned()),
    };
    assert_eq!(
      change_cookie(
        "a=b=c; Path=/; DOMAIN=x.internal; Max-Age=5; HttpOnly",
        &change
      ),
      "a=b=c; Max-Age=5; HttpOnly; Path=/app; Secure; SameSite=Lax"
    );
    assert_eq!(
      change_cookie("a=b; path=/", &CookieChange::default()),
      "a=b; path=/"
    );
  }
}
