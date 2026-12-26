//! What tells answers apart. Everything that may change an answer is either in the key or doesn't
//! reach the server. Otherwise, one client could choose what others get.

use std::fmt::Write;

use http::uri::PathAndQuery;
use http::{HeaderMap, HeaderName, HeaderValue, header};
use limentin_config::Caching;

use crate::Key;

/// Some programs take the address or the method from these, whoever sends them, and don't say so
/// in `Vary`.
const TRICKS: [&str; 14] = [
  "x-original-url",
  "x-original-uri",
  "x-original-host",
  "x-rewrite-url",
  "x-http-method",
  "x-http-method-override",
  "x-method-override",
  "x-host",
  "x-forwarded-port",
  "x-forwarded-prefix",
  "x-forwarded-scheme",
  "x-forwarded-server",
  "x-forwarded-ssl",
  "x-url-scheme",
];

/// Known to servers by these names. All others make no difference.
const CODINGS: [&str; 5] = ["br", "deflate", "gzip", "zstd", "dcz"];

/// A request, as the client sent it and as the server would get it.
pub struct Seen<'a> {
  pub scheme: &'a str,
  pub path: &'a str,
  pub query: Option<&'a str>,
  /// Before the first rule.
  pub before: &'a HeaderMap,
  pub pool: &'a str,
  pub to_server: &'a PathAndQuery,
  pub headers: &'a HeaderMap,
  /// Every request has its own. A header with it changes no answer.
  pub request_id: &'a str,
  /// What the config adds to the key.
  pub more: Vec<String>,
}

/// The key, and what the server gets.
#[must_use]
pub fn read(seen: &Seen, rules: &Caching) -> (Key, PathAndQuery, HeaderMap) {
  let mut headers = seen.headers.clone();
  let is_changed = |name: &HeaderName| {
    let now = seen.headers.get_all(name).iter();
    !now.eq(seen.before.get_all(name).iter())
  };
  for name in TRICKS.map(HeaderName::from_static) {
    if !is_changed(&name) {
      headers.remove(name);
    }
  }
  for name in &rules.without_headers {
    headers.remove(name);
  }
  if rules.without_cookies {
    headers.remove(header::COOKIE);
  }
  sort_codings(&mut headers);

  let host = seen.before.get(header::HOST);
  let host = host.map_or_else(String::new, |host| {
    String::from_utf8_lossy(host.as_bytes()).to_ascii_lowercase()
  });
  let host = short_host(seen.scheme, &host);
  let mut address = format!("{}://{host}{}", seen.scheme, seen.path);
  let query = without(seen.query, &rules.without_query);
  if let Some(query) = &query {
    address.push('?');
    address.push_str(query);
  }
  let to_server = match without(seen.to_server.query(), &rules.without_query) {
    None => seen.to_server.path().to_owned(),
    Some(query) => format!("{}?{query}", seen.to_server.path()),
  };
  // It was valid, and is only shorter now.
  let to_server = to_server
    .try_into()
    .unwrap_or_else(|_| seen.to_server.clone());

  let mut more = seen.pool.to_owned();
  let mut add = |name: &str, value: &dyn std::fmt::Debug| {
    // Quotes keep a value from looking like the next one.
    let _ = write!(more, "\n{name}={value:?}");
  };
  if to_server.as_str() != address_of_client(seen.path, query.as_deref()) {
    add("path", &to_server.as_str());
  }
  let mut names: Vec<&HeaderName> = headers.keys().collect();
  names.sort_by_key(|name| name.as_str());
  for name in names {
    let is_told = [
      ("x-forwarded-host", host),
      ("x-forwarded-proto", seen.scheme),
    ];
    let is_told = is_told.into_iter().find(|(one, _)| name == *one);
    for value in headers.get_all(name) {
      let differs = match is_told {
        // A trusted proxy may say something else than the address.
        Some((_, usual)) => !value.as_bytes().eq_ignore_ascii_case(usual.as_bytes()),
        None => is_changed(name) && name != header::ACCEPT_ENCODING,
      };
      let is_noise = || {
        value
          .to_str()
          .is_ok_and(|value| value.contains(seen.request_id))
      };
      if differs && !is_noise() {
        add(name.as_str(), &value.as_bytes().escape_ascii().to_string());
      }
    }
  }
  for one in &seen.more {
    add("key", one);
  }
  let key = Key {
    address: address.into(),
    more: more.into(),
  };
  (key, to_server, headers)
}

/// Without the port that everybody means anyway.
fn short_host<'a>(scheme: &str, host: &'a str) -> &'a str {
  let usual = if scheme == "https" { ":443" } else { ":80" };
  host.strip_suffix(usual).unwrap_or(host)
}

/// An address as it is in keys.
#[must_use]
pub fn address(written: &str, without_query: &[String]) -> String {
  let (start, query) = match written.split_once('?') {
    Some((start, query)) => (start, Some(query)),
    None => (written, None),
  };
  let start = match start.split_once("://") {
    None => start.to_owned(),
    Some((scheme, rest)) => {
      let scheme = scheme.to_ascii_lowercase();
      let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
      let host = host.to_ascii_lowercase();
      format!("{scheme}://{}/{path}", short_host(&scheme, &host))
    }
  };
  match without(query, without_query) {
    None => start,
    Some(query) => format!("{start}?{query}"),
  }
}

fn address_of_client(path: &str, query: Option<&str>) -> String {
  query.map_or_else(|| path.to_owned(), |query| format!("{path}?{query}"))
}

/// Takes parts out of a query. The others stay in their order, because some servers care.
fn without(query: Option<&str>, names: &[String]) -> Option<String> {
  let query = query?;
  if names.is_empty() {
    return Some(query.to_owned());
  }
  let is_out = |part: &&str| {
    let name = part.split_once('=').map_or(*part, |(name, _)| name);
    names.iter().any(|out| match out.strip_suffix('*') {
      Some(start) => name.starts_with(start),
      None => name == out,
    })
  };
  let parts: Vec<&str> = query.split('&').filter(|part| !is_out(part)).collect();
  let query = parts.join("&");
  (!query.is_empty()).then_some(query)
}

/// Browsers write the same wish in many ways, and each would be an answer of its own.
fn sort_codings(headers: &mut HeaderMap) {
  if !headers.contains_key(header::ACCEPT_ENCODING) {
    return;
  }
  let wishes = headers.get_all(header::ACCEPT_ENCODING).iter();
  let wishes = wishes.filter_map(|value| value.to_str().ok());
  let mut found: Vec<String> = Vec::new();
  for wish in wishes.flat_map(|list| list.split(',')) {
    let (name, more) = wish.split_once(';').unwrap_or((wish, ""));
    let weight = more.trim().strip_prefix("q=");
    let is_refused = weight.is_some_and(|weight| weight.trim().parse() == Ok(0.0_f32));
    let name = name.trim().to_ascii_lowercase();
    if CODINGS.contains(&&*name) && !is_refused {
      found.push(name);
    }
  }
  found.sort();
  found.dedup();
  match HeaderValue::from_str(&found.join(", ")) {
    Ok(value) if !found.is_empty() => {
      headers.insert(header::ACCEPT_ENCODING, value);
    }
    _ => {
      headers.remove(header::ACCEPT_ENCODING);
    }
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use super::*;

  fn rules() -> Caching {
    let text = "[[caches]]\nname = \"c\"\n[[pools]]\nname = \"p\"\nservers = [\"a:1\"]\n\
      [[virtual_servers]]\nname = \"a\"\nlisten = \"127.0.0.1:1\"\nrules = [{ cache = \"c\" }]\n\
      routes = [{ path = \"/\", pool = \"p\" }]";
    let config = limentin_config::Config::parse(text).expect("a config");
    let actions = config
      .virtual_servers
      .first()
      .and_then(|server| server.rules.first());
    match actions.and_then(|rule| rule.actions.first()) {
      Some(limentin_config::Action::Cache(rules)) => Caching::clone(&Arc::clone(rules)),
      _ => panic!("no cache"),
    }
  }

  fn headers(list: &[(&'static str, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static("A.test:443"));
    for (name, value) in list {
      headers.append(*name, HeaderValue::from_str(value).expect(value));
    }
    headers
  }

  fn read_it(
    rules: &Caching,
    query: Option<&str>,
    before: &HeaderMap,
    after: &HeaderMap,
  ) -> (Key, PathAndQuery, HeaderMap) {
    let to_server = address_of_client("/a", query);
    let seen = Seen {
      scheme: "https",
      path: "/a",
      query,
      before,
      pool: "p",
      to_server: &to_server.try_into().expect("a path"),
      headers: after,
      request_id: "1234",
      more: Vec::new(),
    };
    read(&seen, rules)
  }

  #[test]
  fn the_key_is_the_address_and_what_rules_changed() {
    let before = headers(&[("x-a", "client")]);
    let same = |after: &HeaderMap| read_it(&rules(), Some("x=1"), &before, after).0;
    let plain = same(&before);
    assert_eq!(&*plain.address, "https://a.test/a?x=1");
    assert_eq!(&*plain.more, "p");
    let changed = same(&headers(&[("x-a", "rule")]));
    assert_eq!(&*changed.more, "p\nx-a=\"rule\"");
    let added = same(&headers(&[("x-a", "client"), ("x-b", "id 1234")]));
    assert_eq!(added, plain);
    let told = same(&headers(&[
      ("x-a", "client"),
      ("x-forwarded-host", "a.test"),
      ("x-forwarded-proto", "http"),
    ]));
    assert_eq!(&*told.more, "p\nx-forwarded-proto=\"http\"");
  }

  #[test]
  fn people_write_addresses_in_other_ways() {
    let names = ["b".to_owned()];
    for (written, wanted) in [
      ("https://a.test/a?x=1", "https://a.test/a?x=1"),
      ("HTTPS://A.test:443/A?b=1", "https://a.test/A"),
      ("http://a.test:443", "http://a.test:443/"),
    ] {
      assert_eq!(address(written, &names), wanted);
    }
  }

  #[test]
  fn a_value_can_not_look_like_two() {
    let before = headers(&[]);
    let after = headers(&[("x-a", "1\" x-b=\"2")]);
    let (key, ..) = read_it(&rules(), None, &before, &after);
    assert_eq!(&*key.more, "p\nx-a=\"1\\\\\\\" x-b=\\\\\\\"2\"");
  }

  #[test]
  fn what_is_not_in_the_key_does_not_reach_the_server() {
    let mut rules = rules();
    rules.without_query = vec!["utm_*".to_owned(), "id".to_owned()];
    rules.without_headers = vec![HeaderName::from_static("x-ip")];
    rules.without_cookies = true;
    let before = headers(&[
      ("x-original-url", "/admin"),
      ("cookie", "a=b"),
      ("x-c", "1"),
    ]);
    let mut after = before.clone();
    after.insert("x-ip", HeaderValue::from_static("1.2.3.4"));
    let query = Some("utm_a=1&b=2&id&c&idx=3");
    let (key, to_server, sent) = read_it(&rules, query, &before, &after);
    assert_eq!(&*key.address, "https://a.test/a?b=2&c&idx=3");
    assert_eq!(&*key.more, "p");
    assert_eq!(to_server.as_str(), "/a?b=2&c&idx=3");
    let mut left: Vec<&str> = sent.keys().map(HeaderName::as_str).collect();
    left.sort_unstable();
    assert_eq!(left, ["host", "x-c"]);
    let (key, to_server, _) = read_it(&rules, Some("id=1"), &before, &after);
    assert_eq!(
      (&*key.address, to_server.as_str()),
      ("https://a.test/a", "/a")
    );
    // A rule may set such a header, and then it counts.
    after.insert("x-original-url", HeaderValue::from_static("/b"));
    let (key, _, sent) = read_it(&rules, None, &before, &after);
    assert!(key.more.contains("/b") && sent.contains_key("x-original-url"));
  }

  #[test]
  fn the_same_wish_for_codings_looks_the_same() {
    let sorted = |wish: &str| {
      let mut headers = headers(&[("accept-encoding", wish)]);
      sort_codings(&mut headers);
      let wish = headers.get(header::ACCEPT_ENCODING);
      wish.map(|wish| wish.to_str().expect("text").to_owned())
    };
    assert_eq!(
      sorted("gzip, deflate, br").as_deref(),
      Some("br, deflate, gzip")
    );
    assert_eq!(
      sorted("BR;q=1.0, gzip;q=0.5, x, deflate;q=0").as_deref(),
      Some("br, gzip")
    );
    assert_eq!(sorted("identity"), None);
  }
}
