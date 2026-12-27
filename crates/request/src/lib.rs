//! What a request asks for, read strictly and only once. Every protocol ends up here, so the rules
//! and the backend never see two different readings of the same request.

mod condition;
mod range;
mod value;

use std::fmt;

use http::request::Parts;
use http::{Method, header};

pub use condition::{Verdict, check, is_same_for_range, read_date};
pub use range::{Piece, Ranges, content_range, fit_to_request, read_content_range, read_ranges};
pub use value::{decode, join};

/// Where a request wants to go.
#[derive(Debug, Eq, PartialEq)]
pub struct Target {
  /// Lowercase, without the port and without a dot at the end.
  pub host: String,
  /// For the rules, cleaned up: `%61` is `a`, and `//` is `/`. Otherwise `/%61dmin` and `//admin`
  /// would get past a rule for `/admin`, and most backends read them as the same path. It starts
  /// with a slash and never climbs with `..`.
  pub path: String,
  /// The same, but with every slash that the client sent, for the backend.
  pub sent_path: String,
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
  read_opening(request)
}

/// The same for a `CONNECT` that names a protocol. It has a host and a path like other requests.
///
/// # Errors
/// Refuses every request that another server could read differently.
pub fn read_opening(request: &Parts) -> Result<Target, Refusal> {
  // The start of most request smuggling. `hyper` already settles it for HTTP/1, so this only acts
  // if that ever changes.
  if request.headers.contains_key(header::TRANSFER_ENCODING)
    && request.headers.contains_key(header::CONTENT_LENGTH)
  {
    return Err(Refusal::TwoLengths);
  }
  // Some servers can't tell `Transfer_Encoding` from the real one, and would end the body elsewhere.
  if ["transfer_encoding", "content_length"]
    .iter()
    .any(|name| request.headers.contains_key(*name))
  {
    return Err(Refusal::TwoLengths);
  }
  let path = clean_path(request.uri.path())?;
  Ok(Target {
    host: host(request)?,
    path: merge_slashes(&path),
    sent_path: path,
    query: request.uri.query().map(str::to_owned),
  })
}

/// A path that every server reads in the same way, with only those letters encoded that need it.
///
/// # Errors
/// Refuses what doesn't start with a slash, or climbs with `..`.
pub fn clean_path(path: &str) -> Result<String, Refusal> {
  // No address has a `\` in it (RFC 3986). Browsers and some servers read it as `/`, so a rule for
  // `/admin` would not see `/\admin`.
  if !path.starts_with('/') || path.contains('\\') || climbs(path) {
    return Err(Refusal::Path);
  }
  if !path.contains('%') {
    return Ok(path.to_owned());
  }
  let mut clean = String::with_capacity(path.len());
  let mut rest = path;
  while let Some((before, after)) = rest.split_once('%') {
    clean.push_str(before);
    let is_code = |code: &&str| code.bytes().all(|byte| byte.is_ascii_hexdigit());
    let code = after.get(..2).filter(is_code);
    let Some(byte) = code.and_then(|code| u8::from_str_radix(code, 16).ok()) else {
      // Not an encoding, and nobody can say what it is.
      return Err(Refusal::Path);
    };
    if byte == 0 {
      // Where a program in C would think that the path ends.
      return Err(Refusal::Path);
    }
    if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
      clean.push(char::from(byte));
    } else {
      clean.push('%');
      clean.push_str(&code.unwrap_or_default().to_ascii_uppercase());
    }
    rest = after.get(2..).unwrap_or_default();
  }
  clean.push_str(rest);
  Ok(clean)
}

/// `//a///b` is `/a/b`.
#[must_use]
pub fn merge_slashes(path: &str) -> String {
  let mut merged = String::with_capacity(path.len());
  for letter in path.chars() {
    if letter != '/' || !merged.ends_with('/') {
      merged.push(letter);
    }
  }
  merged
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
  read_host(host)
}

/// The host in the value of `Host`: lowercase, without the port and without a dot at the end.
///
/// # Errors
/// Refuses what isn't a host.
pub fn read_host(host: &str) -> Result<String, Refusal> {
  let authority: http::uri::Authority = host.parse().map_err(|_| Refusal::Host)?;
  let name = authority.host();
  // Whoever reads the port in another way than we do may also read another host.
  let port = host.get(name.len()..).unwrap_or("@");
  let is_number = |port: &str| {
    port.bytes().all(|byte| byte.is_ascii_digit())
      && (port.is_empty() || port.parse::<u16>().is_ok())
  };
  let is_good = port.is_empty() || port.strip_prefix(':').is_some_and(is_number);
  let name = name.strip_suffix('.').unwrap_or(name);
  if name.is_empty() || host.contains('@') || !is_good {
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
        sent_path: "/a%20b".into(),
        query: Some("c=d".into())
      }
    );
  }

  #[test]
  fn a_port_is_a_number() {
    for host in [
      "a.com",
      "a.com:",
      "a.com:80",
      "[::1]",
      "[::1]:443",
      "a.com.:1",
    ] {
      assert!(read_host(host).is_ok(), "{host}");
    }
    for host in [
      "a.com:x",
      "a.com:80:81",
      "a.com:+80",
      "a.com:65536",
      "[::1]x",
      "a.com:80@b",
    ] {
      assert_eq!(read_host(host), Err(Refusal::Host), "{host}");
    }
  }

  #[test]
  fn an_underscore_hides_no_length() {
    for name in ["Transfer_Encoding", "content_length"] {
      let read = read_with("/", &[("host", "a"), (name, "1")]);
      assert_eq!(read, Err(Refusal::TwoLengths), "{name}");
    }
  }

  #[test]
  fn different_spellings_of_a_path_are_one_path() {
    for (sent, path) in [
      ("/%61dmin", "/admin"),
      ("//admin///x", "/admin/x"),
      ("/a%2fb%c3%a9", "/a%2Fb%C3%A9"),
      ("/%7Eme", "/~me"),
    ] {
      let target = read_with(sent, &[("host", "a")]).expect("a target");
      assert_eq!(target.path, path);
    }
    let target = read_with("/a//%62", &[("host", "a")]).expect("a target");
    assert_eq!(target.sent_path, "/a//b");
    for path in ["/a%00.png", "/%", "/%6", "/%zz", "/%+1"] {
      assert_eq!(
        read_with(path, &[("host", "a")]),
        Err(Refusal::Path),
        "{path}"
      );
    }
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
  fn refuses_a_backslash_but_not_its_code() {
    assert_eq!(read_with("/\\admin", &[("host", "a")]), Err(Refusal::Path));
    let target = read_with("/a%5cb?c=\\", &[("host", "a")]).expect("a target");
    assert_eq!(target.path, "/a%5Cb");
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
