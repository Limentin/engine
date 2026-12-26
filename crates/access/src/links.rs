//! Addresses that are good for some time, and only as they were made.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use limentin_request::{clean_path, merge_slashes};

const EXPIRES: &str = "expires";
const SIGNATURE: &str = "signature";

/// Why a link isn't good.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BadLink {
  Wrong,
  Expired,
}

/// The two values that the gateway takes out of a query, and the rest of it.
struct Taken<'a> {
  expires: Option<&'a str>,
  signature: Option<&'a str>,
  rest: String,
}

fn take(query: &str) -> Option<Taken<'_>> {
  let (mut expires, mut signature) = (None, None);
  let mut rest = Vec::new();
  for pair in query.split('&').filter(|pair| !pair.is_empty()) {
    let place = match pair.split_once('=') {
      Some((EXPIRES, value)) => Some((&mut expires, value)),
      Some((SIGNATURE, value)) => Some((&mut signature, value)),
      _ => None,
    };
    match place {
      // Twice is a trick.
      Some((Some(_), _)) => return None,
      Some((place, value)) => *place = Some(value),
      None => rest.push(pair),
    }
  }
  Some(Taken {
    expires,
    signature,
    rest: rest.join("&"),
  })
}

fn seal(secret: &[u8], path: &str, rest: &str, expires: &str, whom: &str) -> Option<Hmac<Sha256>> {
  let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
  // No part can have a line break in it, so no two links have the same text. The last one can
  // only come from the config.
  mac.update(format!("limentin link\n{path}\n{rest}\n{expires}\n{whom}").as_bytes());
  Some(mac)
}

/// Adds the end and the signature to an address, which is whole or starts with its path. `whom` is
/// what the config has in `for`, filled in.
///
/// # Errors
/// When it is no address.
pub fn sign_link(secret: &[u8], address: &str, expires: u64, whom: &str) -> Result<String, String> {
  let start = match address.split_once("://") {
    None => 0,
    Some((scheme, rest)) => {
      let host = rest.find('/').ok_or("the address has no path")?;
      scheme.len() + 3 + host
    }
  };
  let (host, place) = address.split_at_checked(start).unwrap_or(("", address));
  let place = place.split('#').next().unwrap_or(place);
  let (path, query) = place.split_once('?').unwrap_or((place, ""));
  let clean = clean_path(path).map_err(|error| error.to_string())?;
  let taken = take(query).ok_or("the address has these values twice")?;
  if taken.expires.or(taken.signature).is_some() {
    return Err("the address is signed already".to_owned());
  }
  let expires = expires.to_string();
  let clean = merge_slashes(&clean);
  let seal = seal(secret, &clean, &taken.rest, &expires, whom).ok_or("no signature")?;
  let signature = BASE64_URL_SAFE_NO_PAD.encode(seal.finalize().into_bytes());
  let more = if taken.rest.is_empty() { "" } else { "&" };
  Ok(format!(
    "{host}{path}?{}{more}{EXPIRES}={expires}&{SIGNATURE}={signature}",
    taken.rest
  ))
}

/// The query without the values of the link, if it is good. `path` is cleaned up.
///
/// # Errors
/// When somebody changed it, or it is too old.
pub fn check_link(
  secret: &[u8],
  path: &str,
  query: Option<&str>,
  whom: &str,
  now: u64,
) -> Result<Option<String>, BadLink> {
  let taken = take(query.unwrap_or_default()).ok_or(BadLink::Wrong)?;
  let (Some(expires), Some(signature)) = (taken.expires, taken.signature) else {
    return Err(BadLink::Wrong);
  };
  let signature = BASE64_URL_SAFE_NO_PAD.decode(signature);
  let signature = signature.map_err(|_| BadLink::Wrong)?;
  let seal = seal(secret, path, &taken.rest, expires, whom).ok_or(BadLink::Wrong)?;
  seal.verify_slice(&signature).map_err(|_| BadLink::Wrong)?;
  let until: u64 = expires.parse().map_err(|_| BadLink::Wrong)?;
  if now >= until {
    return Err(BadLink::Expired);
  }
  Ok(Some(taken.rest).filter(|rest| !rest.is_empty()))
}

#[cfg(test)]
mod tests {
  use super::*;

  const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

  fn check(address: &str, whom: &str, now: u64) -> Result<Option<String>, BadLink> {
    let place = address.strip_prefix("https://a.test").unwrap_or(address);
    let (path, query) = place.split_once('?').expect("a query");
    let path = clean_path(path).expect("a path");
    check_link(SECRET, &path, Some(query), whom, now)
  }

  #[test]
  fn a_link_is_good_as_it_was_made_until_it_ends() {
    let link = sign_link(SECRET, "https://a.test/a%20b?x=1&y=2", 1000, "").expect("a link");
    assert!(link.starts_with("https://a.test/a%20b?x=1&y=2&expires=1000&signature="));
    assert_eq!(check(&link, "", 999), Ok(Some("x=1&y=2".to_owned())));
    assert_eq!(check(&link, "", 1000), Err(BadLink::Expired));
    for (from, to) in [
      ("a%20b", "a%20c"),
      ("x=1", "x=2"),
      ("&y=2", ""),
      ("expires=1000", "expires=2000"),
      ("expires=1000", "expires=1000&expires=2000"),
      ("signature=", "signature=A"),
      ("signature=", "sig="),
      ("x=1&y=2", "y=2&x=1"),
    ] {
      let changed = link.replace(from, to);
      assert_eq!(check(&changed, "", 500), Err(BadLink::Wrong), "{changed}");
    }
    let link = sign_link(SECRET, "/plain", 1000, "").expect("a link");
    assert_eq!(check(&link, "", 1), Ok(None));
    assert!(sign_link(SECRET, &link, 1000, "").is_err());
    assert!(sign_link(SECRET, "https://a.test", 1, "").is_err());
  }

  #[test]
  fn a_link_can_be_for_one_client() {
    let link = sign_link(SECRET, "/x", 1000, "192.0.2.1").expect("a link");
    assert_eq!(check(&link, "192.0.2.1", 1), Ok(None));
    assert_eq!(check(&link, "192.0.2.2", 1), Err(BadLink::Wrong));
  }
}
