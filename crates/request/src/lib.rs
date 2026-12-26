//! What a request asks for, read strictly and only once. Every protocol ends up here, so the rules
//! and the backend never see two different readings of the same request.

use std::fmt;

use http::request::Parts;
use http::{Method, header};

/// Where a request wants to go.
#[derive(Debug, Eq, PartialEq)]
pub struct Target {
  /// Lowercase, without the port and without a dot at the end.
  pub host: String,
  /// As the client sent it. It starts with a slash and never climbs with `..`.
  pub path: String,
  pub query: Option<String>,
}

/// Why a request can't be passed on. The client gets the text and status 400.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
  Host,
  TwoLengths,
  Method,
  Path,
}

impl fmt::Display for Refusal {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Host => "the request needs exactly one valid host",
      Self::TwoLengths => "the request says its length in two ways",
      Self::Method => "this gateway is not a tunnel",
      Self::Path => "the path is not one this gateway passes on",
    })
  }
}

impl std::error::Error for Refusal {}

/// # Errors
/// Refuses every request that another server could read differently.
pub fn read(request: &Parts) -> Result<Target, Refusal> {
  if request.method == Method::CONNECT {
    return Err(Refusal::Method);
  }
  // The start of most request smuggling. `hyper` already settles it for HTTP/1, so this only acts
  // if that ever changes.
  if request.headers.contains_key(header::TRANSFER_ENCODING)
    && request.headers.contains_key(header::CONTENT_LENGTH)
  {
    return Err(Refusal::TwoLengths);
  }
  let path = request.uri.path();
  if !path.starts_with('/') || climbs(path) {
    return Err(Refusal::Path);
  }
  Ok(Target {
    host: host(request)?,
    path: path.to_owned(),
    query: request.uri.query().map(str::to_owned),
  })
}

fn host(request: &Parts) -> Result<String, Refusal> {
  let mut values = request.headers.get_all(header::HOST).iter();
  let in_header = match (values.next(), values.next()) {
    (Some(value), None) => Some(value.to_str().map_err(|_| Refusal::Host)?),
    (None, None) => None,
    _ => return Err(Refusal::Host),
  };
  // `GET http://example.com/ HTTP/1.1` names the host too, and so do HTTP/2 and 3.
  let in_target = request.uri.authority().map(http::uri::Authority::as_str);
  let host = match (in_header, in_target) {
    (Some(one), Some(other)) if !one.eq_ignore_ascii_case(other) => return Err(Refusal::Host),
    (Some(host), _) | (None, Some(host)) => host,
    (None, None) => return Err(Refusal::Host),
  };
  let authority: http::uri::Authority = host.parse().map_err(|_| Refusal::Host)?;
  let name = authority.host();
  let name = name.strip_suffix('.').unwrap_or(name);
  if name.is_empty() || host.contains('@') {
    return Err(Refusal::Host);
  }
  Ok(name.to_ascii_lowercase())
}

/// Whether some server could read `.` or `..` as a step in this path, also when it is encoded.
/// `/public/..%2fadmin` would get past a rule for `/public` and end up at `/admin`.
fn climbs(path: &str) -> bool {
  let path = path
    .to_ascii_lowercase()
    .replace("%2e", ".")
    .replace("%2f", "/")
    .replace("%5c", "/");
  // Some servers drop what follows a `;` in a step.
  path
    .split(['/', '\\'])
    .map(|step| step.split_once(';').map_or(step, |(step, _)| step))
    .any(|step| step == "." || step == "..")
}

#[cfg(test)]
mod tests {
  use super::*;

  fn read_with(uri: &str, headers: &[(&str, &str)]) -> Result<Target, Refusal> {
    let mut request = http::Request::builder().uri(uri);
    for (name, value) in headers {
      request = request.header(*name, *value);
    }
    read(&request.body(()).expect("a request").into_parts().0)
  }

  #[test]
  fn reads_host_path_and_query() {
    let target = read_with("/a%20b?c=d", &[("host", "Example.COM.:8080")]).expect("a target");
    assert_eq!(
      target,
      Target {
        host: "example.com".into(),
        path: "/a%20b".into(),
        query: Some("c=d".into())
      }
    );
  }

  #[test]
  fn refuses_no_host_two_hosts_and_bad_hosts() {
    assert_eq!(read_with("/", &[]), Err(Refusal::Host));
    assert_eq!(
      read_with("/", &[("host", "a"), ("host", "a")]),
      Err(Refusal::Host)
    );
    for host in ["", "a b", "me@a", "a/b", ":80"] {
      assert_eq!(
        read_with("/", &[("host", host)]),
        Err(Refusal::Host),
        "{host:?}"
      );
    }
  }

  #[test]
  fn refuses_two_different_hosts_in_one_request() {
    assert!(read_with("http://a/", &[("host", "A")]).is_ok());
    assert_eq!(read_with("http://a/", &[("host", "b")]), Err(Refusal::Host));
  }

  #[test]
  fn refuses_two_lengths() {
    let headers = [
      ("host", "a"),
      ("content-length", "3"),
      ("transfer-encoding", "chunked"),
    ];
    assert_eq!(read_with("/", &headers), Err(Refusal::TwoLengths));
  }

  #[test]
  fn refuses_paths_that_climb_in_any_spelling() {
    for path in [
      "/a/../b",
      "/..",
      "/a/./b",
      "/a/%2E%2e/b",
      "/a/..%2Fb",
      "/a/..%5cb",
      "/a/..;x/b",
    ] {
      assert_eq!(
        read_with(path, &[("host", "a")]),
        Err(Refusal::Path),
        "{path}"
      );
    }
    for path in ["/a..b", "/...", "/.well-known/x", "/a%2fb"] {
      assert!(read_with(path, &[("host", "a")]).is_ok(), "{path}");
    }
  }

  #[test]
  fn refuses_tunnels_and_a_star() {
    let request = http::Request::connect("a:443")
      .header("host", "a:443")
      .body(())
      .expect("one");
    assert_eq!(read(&request.into_parts().0), Err(Refusal::Method));
    assert_eq!(read_with("*", &[("host", "a")]), Err(Refusal::Path));
  }
}
