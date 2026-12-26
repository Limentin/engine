//! What a backend says about its own address and cookies, as the client may see it.

use http::{HeaderMap, HeaderValue, header};
use limentin_config::CookieChange;

/// A `Location` that leads to the gateway instead of the backend, whose address no client knows.
/// `prefix` is what the gateway took off the path. `None` if it is fine as it is.
#[must_use]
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
