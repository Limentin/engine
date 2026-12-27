//! What a script learns about its request, by the names of the Common Gateway Interface (RFC 3875).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use http::header;
use http::request::Parts;
use http::uri::PathAndQuery;
use limentin_config::FastCgi;

pub const NO_SCRIPT: &str = "the path doesn't lead to a script";
/// Of the name of a file. What is longer is rather a part of the name.
const LONGEST_ENDING: usize = 8;

/// What the head of a request doesn't say.
#[derive(Clone, Debug)]
pub struct About {
  pub client: SocketAddr,
  /// What the client connected to.
  pub local: SocketAddr,
  pub is_https: bool,
  /// The host that the client asked for, without a port.
  pub host: String,
  /// Path and query as the client sent them, before any rule.
  pub target: Option<String>,
  /// Who signed in at the gateway.
  pub user: Option<String>,
  /// On top of the others. An empty value takes one away.
  pub params: Vec<(String, String)>,
}

/// Which script answers, as names below the folder.
#[derive(Debug, Eq, PartialEq)]
pub struct Script {
  pub name: String,
  /// What comes behind it in the path.
  pub info: String,
}

/// `folder` is where the server finds its scripts.
#[must_use]
pub fn pairs(
  script: &Script,
  folder: &str,
  head: &Parts,
  path: &PathAndQuery,
  about: &About,
) -> Vec<(String, String)> {
  let target = about.target.as_deref().unwrap_or(path.as_str());
  let mut pairs = Vec::with_capacity(24 + head.headers.len());
  let mut add = |name: &str, value: &str| pairs.push((name.to_owned(), value.to_owned()));
  add("GATEWAY_INTERFACE", "CGI/1.1");
  add("SERVER_SOFTWARE", "limentin");
  // PHP starts only when it is there.
  add("REDIRECT_STATUS", "200");
  add("REQUEST_METHOD", head.method.as_str());
  add("REQUEST_URI", target);
  add("QUERY_STRING", path.query().unwrap_or(""));
  add("SERVER_PROTOCOL", &format!("{:?}", head.version));
  add(
    "REQUEST_SCHEME",
    if about.is_https { "https" } else { "http" },
  );
  if about.is_https {
    add("HTTPS", "on");
  }
  add("DOCUMENT_ROOT", folder);
  add("DOCUMENT_URI", &script.name);
  add("SCRIPT_NAME", &script.name);
  add("SCRIPT_FILENAME", &format!("{folder}{}", script.name));
  // Many scripts read it without looking if it is there.
  add("PATH_INFO", &script.info);
  if !script.info.is_empty() {
    add("PATH_TRANSLATED", &format!("{folder}{}", script.info));
  }
  add("REMOTE_ADDR", &about.client.ip().to_canonical().to_string());
  add("REMOTE_PORT", &about.client.port().to_string());
  add("SERVER_ADDR", &about.local.ip().to_canonical().to_string());
  add("SERVER_PORT", &about.local.port().to_string());
  add("SERVER_NAME", &about.host);
  if let Some(user) = &about.user {
    add("REMOTE_USER", user);
  }
  let text = |name| head.headers.get(name).map(|value| read(value.as_bytes()));
  for (name, header) in [
    ("CONTENT_TYPE", header::CONTENT_TYPE),
    ("CONTENT_LENGTH", header::CONTENT_LENGTH),
  ] {
    add(name, &text(header).unwrap_or_default());
  }
  if !head.headers.contains_key(header::HOST) {
    add("HTTP_HOST", &about.host);
  }
  for name in head.headers.keys() {
    if let Some(as_param) = name_of_header(name.as_str()) {
      let values = head.headers.get_all(name).iter();
      let values: Vec<_> = values.map(|value| read(value.as_bytes())).collect();
      let between = if name == header::COOKIE { "; " } else { ", " };
      pairs.push((as_param, values.join(between)));
    }
  }
  for (name, value) in &about.params {
    pairs.retain(|(known, _)| known != name);
    if !value.is_empty() {
      pairs.push((name.clone(), value.clone()));
    }
  }
  pairs
}

/// Scripts expect bytes. Those that aren't UTF-8 are rare, and lose what can't be read.
fn read(value: &[u8]) -> String {
  String::from_utf8_lossy(value).into_owned()
}

/// Nothing for a header that scripts must not see.
fn name_of_header(name: &str) -> Option<String> {
  // A script can't tell `x_user` from `x-user`, so a client could pretend to be the gateway. And
  // `proxy` would become the setting of many libraries for where to send their own requests.
  let is_plain = name
    .bytes()
    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
  if !is_plain || matches!(name, "content-type" | "content-length" | "proxy") {
    return None;
  }
  Some(format!(
    "HTTP_{}",
    name.to_ascii_uppercase().replace('-', "_")
  ))
}

/// Which script a path means. PHP goes back along a path until it finds a file, and runs that one. So
/// for `/photo.jpg/a.php` it could run what somebody uploaded as a photo.
///
/// # Errors
/// When the path can't be the name of a script.
pub fn find(settings: &FastCgi, path: &str) -> Result<Script, &'static str> {
  if let Some(script) = &settings.script {
    return Ok(Script {
      name: script.clone(),
      info: String::new(),
    });
  }
  let mut path = decode(path).ok_or("the path can't be the name of a script")?;
  let ending = &settings.ending;
  let mut ends = path.match_indices(ending.as_str());
  let end = ends.find_map(|(at, _)| {
    let end = at + ending.len();
    path.get(end..)?.starts_with('/').then_some(end)
  });
  let info = end.map_or_else(String::new, |end| path.split_off(end));
  if path.ends_with('/') {
    path.push_str(&settings.index);
  }
  let is_index = || path.ends_with(&format!("/{}", settings.index));
  let is_script = path.ends_with(ending.as_str()) || is_index();
  let mut above = path.split('/').rev().skip(1);
  if !settings.any_path && (!is_script || above.any(looks_like_file)) {
    return Err(NO_SCRIPT);
  }
  Ok(Script { name: path, info })
}

/// `photo.jpg`, but not `v1.2` or `.well-known`.
fn looks_like_file(step: &str) -> bool {
  let Some((name, ending)) = step.rsplit_once('.') else {
    return false;
  };
  !name.is_empty()
    && ending.len() <= LONGEST_ENDING
    && ending.bytes().all(|byte| byte.is_ascii_alphanumeric())
    && ending.bytes().any(|byte| byte.is_ascii_alphabetic())
}

/// Whether one of the folders on the way to a script is really a file, such as an upload without an
/// ending. Nobody can say that when the server is on another computer.
pub fn leads_through_file(folder: &str, script: &str) -> bool {
  let whole = PathBuf::from(format!("{folder}{script}"));
  let above = whole.ancestors().skip(1);
  let mut above = above.take_while(|path| path.starts_with(folder) && *path != Path::new(folder));
  above.any(Path::is_file)
}

/// Nothing if it would lead out of the folder, or isn't text.
fn decode(path: &str) -> Option<String> {
  let mut plain = Vec::with_capacity(path.len());
  let mut bytes = path.bytes();
  while let Some(byte) = bytes.next() {
    if byte != b'%' {
      plain.push(byte);
      continue;
    }
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let (high, low) = (digit(bytes.next()?)?, digit(bytes.next()?)?);
    plain.push(u8::try_from(high * 16 + low).ok()?);
  }
  let plain = String::from_utf8(plain).ok()?;
  let is_good = plain.starts_with('/')
    && !plain.contains(['\0', '\\'])
    && !plain.split('/').any(|step| step == ".." || step == ".");
  is_good.then_some(plain)
}

#[cfg(test)]
mod tests {
  use http::Request;

  use super::*;

  fn settings(more: impl FnOnce(&mut FastCgi)) -> FastCgi {
    let mut settings = FastCgi {
      folder: "/srv/shop".to_owned(),
      real: None,
      script: None,
      index: "index.php".to_owned(),
      ending: ".php".to_owned(),
      any_path: false,
      params: Vec::new(),
      keep: 0,
      unknown_length: 0,
    };
    more(&mut settings);
    settings
  }

  fn about() -> About {
    About {
      client: ([203, 0, 113, 7], 50_000).into(),
      local: ([192, 0, 2, 1], 443).into(),
      is_https: true,
      host: "shop.test".to_owned(),
      target: Some("/basket/7?a=b%20c".to_owned()),
      user: Some("ann".to_owned()),
      params: vec![
        ("APP_ENV".to_owned(), "prod".to_owned()),
        ("SERVER_SOFTWARE".to_owned(), String::new()),
        ("SERVER_NAME".to_owned(), "other.test".to_owned()),
      ],
    }
  }

  fn learned(
    settings: &FastCgi,
    path: &'static str,
    headers: &[(&str, &str)],
  ) -> Vec<(String, String)> {
    let mut request = Request::post("/");
    for (name, value) in headers {
      request = request.header(*name, *value);
    }
    let (head, ()) = request.body(()).expect("a request").into_parts();
    let path = PathAndQuery::from_static(path);
    let script = find(settings, path.path()).expect("a script");
    pairs(&script, "/srv/shop", &head, &path, &about())
  }

  fn get<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let mut found = pairs.iter().filter(|(known, _)| known == name);
    let value = found.next().map(|(_, value)| value.as_str());
    assert!(found.next().is_none(), "{name} is there twice");
    value
  }

  #[test]
  fn a_script_learns_everything_about_its_request() {
    let headers = [
      ("host", "shop.test:443"),
      ("content-type", "text/plain"),
      ("content-length", "5"),
      ("cookie", "a=1"),
      ("cookie", "b=2"),
      ("accept", "x"),
      ("accept", "y"),
    ];
    let pairs = learned(&settings(|_| {}), "/index.php?a=b%20c", &headers);
    for (name, value) in [
      ("SCRIPT_FILENAME", "/srv/shop/index.php"),
      ("SCRIPT_NAME", "/index.php"),
      ("DOCUMENT_ROOT", "/srv/shop"),
      ("REQUEST_URI", "/basket/7?a=b%20c"),
      ("QUERY_STRING", "a=b%20c"),
      ("REQUEST_METHOD", "POST"),
      ("SERVER_PROTOCOL", "HTTP/1.1"),
      ("HTTPS", "on"),
      ("REMOTE_ADDR", "203.0.113.7"),
      ("REMOTE_USER", "ann"),
      ("SERVER_PORT", "443"),
      ("CONTENT_TYPE", "text/plain"),
      ("CONTENT_LENGTH", "5"),
      ("HTTP_HOST", "shop.test:443"),
      ("HTTP_COOKIE", "a=1; b=2"),
      ("HTTP_ACCEPT", "x, y"),
      ("APP_ENV", "prod"),
      ("SERVER_NAME", "other.test"),
    ] {
      assert_eq!(get(&pairs, name), Some(value), "{name}");
    }
    assert_eq!(get(&pairs, "PATH_INFO"), Some(""));
    for name in ["PATH_TRANSLATED", "SERVER_SOFTWARE", "HTTP_CONTENT_TYPE"] {
      assert_eq!(get(&pairs, name), None, "{name}");
    }
  }

  #[test]
  fn a_client_can_not_pretend_to_be_the_gateway() {
    let headers = [
      ("x_user", "root"),
      ("proxy", "http://evil.test"),
      ("x-user", "ann"),
    ];
    let pairs = learned(&settings(|_| {}), "/a.php", &headers);
    assert_eq!(get(&pairs, "HTTP_X_USER"), Some("ann"));
    assert_eq!(get(&pairs, "HTTP_PROXY"), None);
    assert_eq!(
      get(&pairs, "HTTP_HOST"),
      Some("shop.test"),
      "HTTP/2 sends none"
    );
  }

  #[test]
  fn the_path_says_which_script_it_is() {
    let find = |path| {
      let script = find(&settings(|_| {}), path).expect("a script");
      (script.name, script.info)
    };
    let is = |name: &str, info: &str| (name.to_owned(), info.to_owned());
    assert_eq!(find("/a.php"), is("/a.php", ""));
    assert_eq!(find("/"), is("/index.php", ""));
    assert_eq!(find("/blog/"), is("/blog/index.php", ""));
    assert_eq!(find("/a.php/b/c.php"), is("/a.php", "/b/c.php"));
    assert_eq!(find("/a.php-x/b.php"), is("/a.php-x/b.php", ""));
    assert_eq!(find("/caf%C3%A9.php"), is("/café.php", ""));
    let one = settings(|settings| settings.script = Some("/index.php".to_owned()));
    let script = super::find(&one, "/basket/%ff").expect("always the same");
    assert_eq!(script.name, "/index.php");
  }

  #[test]
  fn an_upload_is_never_a_script() {
    let (normal, open) = (
      settings(|_| {}),
      settings(|settings| settings.any_path = true),
    );
    for path in [
      "/uploads/x.jpg/a.php",
      "/uploads/x.jpg/a.php/b",
      "/uploads/x%2ejpg%2fa.php",
      "/uploads/x.jpg/",
      "/uploads/x.jpg",
      "/x.jpg/b/a.php",
      "/x.phar/a.php",
      "/a.php.",
      "/a.PHP",
      "/about",
    ] {
      assert_eq!(find(&normal, path), Err(NO_SCRIPT), "{path}");
      assert!(find(&open, path).is_ok(), "{path}");
    }
    for path in ["/v1.2/a.php", "/.well-known/a.php", "/a.php/x.jpg", "/a/"] {
      assert_eq!(find(&normal, path), find(&open, path), "{path}");
      assert!(find(&normal, path).is_ok(), "{path}");
    }
    let one = settings(|settings| settings.script = Some("/front".to_owned()));
    assert!(find(&one, "/x.jpg/a.php").is_ok(), "always the same script");
    let index = settings(|settings| settings.index = "main".to_owned());
    assert!(find(&index, "/a/").is_ok(), "the config named it");
  }

  #[test]
  fn a_file_is_no_folder() {
    let here = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    assert!(leads_through_file(here, "/params.rs/a.php"));
    assert!(leads_through_file(here, "/params.rs/b/a.php"));
    assert!(!leads_through_file(here, "/params.rs"));
    assert!(!leads_through_file(here, "/nowhere/a.php"));
  }

  #[test]
  fn no_path_leads_out_of_the_folder() {
    for path in [
      "/../x.php",
      "/a/%2e%2e/x.php",
      "/a%2f..%2fx.php",
      "/a%00.php",
      "/%ff.php",
      "/%4",
      "/%zz",
      "/a%5c..%5cx.php",
      "/./x.php",
    ] {
      assert!(find(&settings(|_| {}), path).is_err(), "{path}");
    }
  }
}
