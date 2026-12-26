use std::net::IpAddr;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};

/// Headers about one connection, which end at the gateway (RFC 9110, section 7.6.1).
const OF_THE_CONNECTION: [HeaderName; 9] = [
  header::CONNECTION,
  header::PROXY_AUTHENTICATE,
  header::PROXY_AUTHORIZATION,
  header::TE,
  header::TRAILER,
  header::TRANSFER_ENCODING,
  header::UPGRADE,
  HeaderName::from_static("keep-alive"),
  HeaderName::from_static("proxy-connection"),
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
  for name in named.iter().chain(&OF_THE_CONNECTION) {
    headers.remove(name);
  }
}

/// Tells the backend who the client is. What the client says about itself is thrown away.
pub fn set_forwarded_headers(headers: &mut HeaderMap, client: IpAddr, scheme: &'static str) {
  headers.remove(header::FORWARDED);
  // An IPv4 client of an IPv6 socket is written as IPv4.
  if let Ok(client) = HeaderValue::from_str(&client.to_canonical().to_string()) {
    headers.insert("x-forwarded-for", client);
  }
  headers.insert("x-forwarded-proto", HeaderValue::from_static(scheme));
  match headers.get(header::HOST).cloned() {
    Some(host) => headers.insert("x-forwarded-host", host),
    None => headers.remove("x-forwarded-host"),
  };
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
  fn keeps_host_and_length_even_if_connection_names_them() {
    let mut map = headers(&[
      ("connection", "host, content-length"),
      ("host", "a"),
      ("content-length", "1"),
    ]);
    remove_connection_headers(&mut map);
    assert_eq!(map, headers(&[("host", "a"), ("content-length", "1")]));
  }

  #[test]
  fn replaces_what_the_client_claims() {
    let mut map = headers(&[
      ("host", "a"),
      ("x-forwarded-for", "6.6.6.6"),
      ("forwarded", "for=x"),
    ]);
    set_forwarded_headers(
      &mut map,
      "::ffff:10.0.0.1".parse().expect("an address"),
      "http",
    );
    let expected = [
      ("host", "a"),
      ("x-forwarded-for", "10.0.0.1"),
      ("x-forwarded-proto", "http"),
      ("x-forwarded-host", "a"),
    ];
    assert_eq!(map, headers(&expected));
  }
}
