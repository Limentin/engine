use std::net::IpAddr;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};

/// Headers about one connection, which end at the gateway (RFC 9110, section 7.6.1).
const OF_THE_CONNECTION: [HeaderName; 10] = [
  header::CONNECTION,
  header::PROXY_AUTHENTICATE,
  header::PROXY_AUTHORIZATION,
  header::TE,
  header::TRAILER,
  header::TRANSFER_ENCODING,
  header::UPGRADE,
  HeaderName::from_static("keep-alive"),
  HeaderName::from_static("proxy-connection"),
  HeaderName::from_static("http2-settings"),
];

/// Removes what belongs to one connection only, also the headers that `Connection` names.
pub fn remove_connection_headers(headers: &mut HeaderMap) {
  let named: Vec<HeaderName> = headers
    .get_all(header::CONNECTION)
    .iter()
    .filter_map(|value| value.to_str().ok())
    .flat_map(|value| value.split(','))
    .filter_map(|name| name.trim().parse().ok())
    // A client can't use this to take away what the backend needs to read the request.
    .filter(|name| name != header::HOST && name != header::CONTENT_LENGTH)
    .collect();
  // The one wish about a connection that every gateway has to repeat: gRPC depends on it.
  let wants_trailers = headers
    .get_all(header::TE)
    .iter()
    .filter_map(|value| value.to_str().ok())
    .flat_map(|value| value.split(','))
    .any(|wish| wish.trim().eq_ignore_ascii_case("trailers"));
  for name in named.iter().chain(&OF_THE_CONNECTION) {
    headers.remove(name);
  }
  if wants_trailers {
    headers.insert(header::TE, HeaderValue::from_static("trailers"));
  }
}

/// Takes a header out before the gateway sets it, also as `X_User` when it is `X-User`. Many
/// backends can't tell the two apart, and a client would get past us with the other one.
pub fn take_out(headers: &mut HeaderMap, name: &HeaderName) {
  headers.remove(name);
  let is_same = |other: &HeaderName| {
    let letters = other.as_str().bytes();
    letters
      .map(|letter| if letter == b'_' { b'-' } else { letter })
      .eq(name.as_str().bytes())
  };
  while let Some(other) = headers.keys().find(|other| is_same(other)).cloned() {
    headers.remove(other);
  }
}

/// HTTP/2 may send the cookies one by one. HTTP/1 knows only one header with all of them.
pub fn join_cookies(headers: &mut HeaderMap) {
  if headers.get_all(header::COOKIE).iter().nth(1).is_none() {
    return;
  }
  let all: Vec<&[u8]> = headers
    .get_all(header::COOKIE)
    .iter()
    .map(HeaderValue::as_bytes)
    .collect();
  if let Ok(all) = HeaderValue::from_bytes(&all.join(b"; ".as_slice())) {
    headers.insert(header::COOKIE, all);
  }
}

/// Who the client is, for the backend.
pub struct Forwarded<'a> {
  pub client: IpAddr,
  /// Trusted proxies between the client and us, nearest to the client first.
  pub through: &'a [IpAddr],
  /// The host the client asked for.
  pub host: &'a str,
  pub scheme: &'static str,
  /// Whether the request comes from a trusted proxy, which may know host and scheme better.
  pub trusted: bool,
}

/// Tells the backend who the client is. What a stranger says about itself is thrown away.
pub fn set_forwarded_headers(headers: &mut HeaderMap, forwarded: &Forwarded) {
  headers.remove(header::FORWARDED);
  // An IPv4 client of an IPv6 socket is written as IPv4.
  let chain: Vec<String> = std::iter::once(&forwarded.client)
    .chain(forwarded.through)
    .map(|address| address.to_canonical().to_string())
    .collect();
  let mut set = |name: &'static str, value: &str, keep: bool| {
    if keep && headers.get_all(name).iter().count() == 1 {
      return;
    }
    let name = HeaderName::from_static(name);
    take_out(headers, &name);
    if let Ok(value) = HeaderValue::from_str(value) {
      headers.insert(name, value);
    }
  };
  set("x-forwarded-for", &chain.join(", "), false);
  set("x-forwarded-proto", forwarded.scheme, forwarded.trusted);
  set("x-forwarded-host", forwarded.host, forwarded.trusted);
}

#[cfg(test)]
mod tests {
  use super::*;

  fn headers(list: &[(&'static str, &'static str)]) -> HeaderMap {
    list
      .iter()
      .map(|(name, value)| {
        (
          HeaderName::from_static(name),
          HeaderValue::from_static(value),
        )
      })
      .collect()
  }

  #[test]
  fn removes_connection_headers_and_those_it_names() {
    let mut map = headers(&[
      ("connection", "close, X-Secret"),
      ("x-secret", "1"),
      ("keep-alive", "timeout=5"),
      ("upgrade", "h2c"),
      ("accept", "*/*"),
    ]);
    remove_connection_headers(&mut map);
    assert_eq!(map, headers(&[("accept", "*/*")]));
  }

  #[test]
  fn keeps_the_wish_for_trailers_and_no_other_one() {
    let mut map = headers(&[("te", "gzip, Trailers"), ("connection", "te")]);
    remove_connection_headers(&mut map);
    assert_eq!(map, headers(&[("te", "trailers")]));
    let mut map = headers(&[("te", "gzip")]);
    remove_connection_headers(&mut map);
    assert!(map.is_empty());
  }

  #[test]
  fn joins_cookies_in_their_order() {
    let mut map = headers(&[("cookie", "a=1")]);
    map.append("cookie", HeaderValue::from_static("b=2; c=3"));
    join_cookies(&mut map);
    assert_eq!(map, headers(&[("cookie", "a=1; b=2; c=3")]));
  }

  #[test]
  fn keeps_host_and_length_even_if_connection_names_them() {
    let mut map = headers(&[
      ("connection", "host, content-length"),
      ("host", "a"),
      ("content-length", "1"),
    ]);
    remove_connection_headers(&mut map);
    assert_eq!(map, headers(&[("host", "a"), ("content-length", "1")]));
  }

  const CLAIMS: [(&str, &str); 5] = [
    ("host", "a"),
    ("x-forwarded-for", "6.6.6.6"),
    ("x-forwarded-proto", "https"),
    ("x-forwarded-host", "b"),
    ("forwarded", "for=x"),
  ];

  #[test]
  fn replaces_what_a_stranger_claims() {
    let mut map = headers(&CLAIMS);
    let forwarded = Forwarded {
      client: "::ffff:10.0.0.1".parse().expect("an address"),
      through: &[],
      host: "a",
      scheme: "http",
      trusted: false,
    };
    set_forwarded_headers(&mut map, &forwarded);
    let expected = [
      ("host", "a"),
      ("x-forwarded-for", "10.0.0.1"),
      ("x-forwarded-proto", "http"),
      ("x-forwarded-host", "a"),
    ];
    assert_eq!(map, headers(&expected));
  }

  #[test]
  fn keeps_what_a_trusted_proxy_knows_better() {
    let mut map = headers(&CLAIMS);
    let forwarded = Forwarded {
      client: "1.1.1.1".parse().expect("an address"),
      through: &["10.0.0.2".parse().expect("an address")],
      host: "a",
      scheme: "http",
      trusted: true,
    };
    set_forwarded_headers(&mut map, &forwarded);
    let expected = [
      ("host", "a"),
      ("x-forwarded-for", "1.1.1.1, 10.0.0.2"),
      ("x-forwarded-proto", "https"),
      ("x-forwarded-host", "b"),
    ];
    assert_eq!(map, headers(&expected));
  }

  #[test]
  fn takes_a_header_out_however_it_is_spelled() {
    let mut map = headers(&[
      ("x_user", "a"),
      ("x-user", "b"),
      ("x_users", "c"),
      ("x_user", "d"),
    ]);
    take_out(&mut map, &HeaderName::from_static("x-user"));
    assert_eq!(map, headers(&[("x_users", "c")]));
  }
}
