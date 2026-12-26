//! Tokens that belong to somebody: whoever steals one can't use it, because it takes a key or a
//! certificate too (RFC 9449 and RFC 8705).

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::Uri;
use limentin_config::Algorithm;
use serde_json::Value;

use crate::jwt::{Refusal, Unchecked, is_kind};
use crate::keys::{Key, hash, thumbprint};

/// How old a proof may be, or how far its clock may be ahead.
const FRESH: Duration = Duration::from_secs(60);
/// Proofs to remember. When there are more in this time, the oldest are forgotten, and could be
/// used a second time within their minute.
const REMEMBERED: usize = 100_000;

/// What a client shows besides its token.
#[derive(Clone, Copy, Debug, Default)]
pub struct Shown<'a> {
  /// The header `DPoP`, if there is exactly one.
  pub proof: Option<&'a str>,
  /// Its certificate, in DER.
  pub certificate: Option<&'a [u8]>,
  pub method: &'a str,
  /// Where it sent the request, without the query.
  pub address: &'a str,
}

/// The proofs that were used already.
#[derive(Default)]
pub struct Seen(Mutex<Used>);

#[derive(Default)]
struct Used {
  /// For the other gateways, if there are any.
  unsaid: Option<Vec<String>>,
  now: HashMap<String, ()>,
  before: HashMap<String, ()>,
  since: Duration,
}

impl Seen {
  /// `false` if it was there before.
  fn is_new(&self, proof: String, now: Duration) -> bool {
    let mut used = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    // A proof is good for twice this time at most, from the first moment to the last.
    if now.saturating_sub(used.since) > 2 * FRESH || used.now.len() >= REMEMBERED / 2 {
      used.before = std::mem::take(&mut used.now);
      used.since = now;
    }
    if used.before.contains_key(&proof) {
      return false;
    }
    let is_new = used.now.insert(proof.clone(), ()).is_none();
    if is_new && let Some(unsaid) = &mut used.unsaid {
      unsaid.push(proof);
    }
    is_new
  }

  /// Proofs that came since the last time, for the other gateways.
  pub fn news(&self) -> Vec<String> {
    let mut used = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    used.unsaid.replace(Vec::new()).unwrap_or_default()
  }

  /// Another gateway saw this one.
  pub fn hear(&self, proof: String) {
    let mut used = self.0.lock().unwrap_or_else(PoisonError::into_inner);
    if used.now.len() < REMEMBERED {
      used.now.insert(proof, ());
    }
  }
}

/// Whether the client is the one that the token belongs to. Most tokens belong to whoever has
/// them, and then a proof isn't needed.
pub fn check_holder(
  token: &str,
  claims: &Value,
  shown: &Shown<'_>,
  seen: &Seen,
  now: SystemTime,
) -> Result<(), Refusal> {
  let Some(holder) = claims.get("cnf") else {
    return Ok(());
  };
  let text = |name: &str| holder.get(name).and_then(Value::as_str);
  if let Some(wanted) = text("x5t#S256") {
    let own = shown.certificate.map(hash);
    return if own.as_deref() == Some(wanted) {
      Ok(())
    } else {
      Err(Refusal::Holder)
    };
  }
  // Another way to say whom it belongs to must not count as nobody.
  let wanted = text("jkt").ok_or(Refusal::Holder)?;
  let proof = shown.proof.ok_or(Refusal::Proof)?;
  let id = check_proof(proof, wanted, token, shown, now)?;
  let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
  if seen.is_new(id, now) {
    Ok(())
  } else {
    Err(Refusal::Replayed)
  }
}

/// Returns what makes the proof different from all others.
fn check_proof(
  proof: &str,
  wanted: &str,
  token: &str,
  shown: &Shown<'_>,
  now: SystemTime,
) -> Result<String, Refusal> {
  let proof = Unchecked::read(proof).map_err(|_| Refusal::Proof)?;
  let algorithm = proof.algorithm_of(&Algorithm::all(false));
  let algorithm = algorithm.map_err(|_| Refusal::Proof)?;
  let jwk = proof.head.get("jwk").ok_or(Refusal::Proof)?;
  if !is_kind(&proof.head, "dpop+jwt") || jwk.get("d").or(jwk.get("priv")).is_some() {
    return Err(Refusal::Proof);
  }
  let print = thumbprint(jwk).ok_or(Refusal::Proof)?;
  if print != wanted {
    return Err(Refusal::Holder);
  }
  let key = Key::from_jwk(jwk).ok_or(Refusal::Proof)?;
  let claims = proof.verify(algorithm, std::iter::once(&key));
  let claims = claims.map_err(|_| Refusal::Proof)?;
  let text = |name: &str| claims.get(name).and_then(Value::as_str);
  let made = claims.get("iat").and_then(Value::as_f64);
  let made = made.ok_or(Refusal::Proof)?;
  let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
  let is_fresh = (now.as_secs_f64() - made).abs() <= FRESH.as_secs_f64();
  let is_here = text("htu").is_some_and(|address| is_same_place(address, shown.address));
  let is_for_this = text("ath") == Some(hash(token).as_str());
  if !is_fresh || !is_here || !is_for_this || text("htm") != Some(shown.method) {
    return Err(Refusal::Proof);
  }
  let id = text("jti").filter(|id| !id.is_empty());
  let id = id.ok_or(Refusal::Proof)?;
  Ok(hash(format!("{print} {id}")))
}

fn is_same_place(one: &str, other: &str) -> bool {
  let read = |text: &str| {
    let uri: Uri = text.split(['?', '#']).next()?.parse().ok()?;
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let usual = if scheme == "https" { 443 } else { 80 };
    let host = uri.host()?.to_ascii_lowercase();
    let port = uri.port_u16().unwrap_or(usual);
    Some((scheme, host, port, uri.path().to_owned()))
  };
  let one = read(one);
  one.is_some() && one == read(other)
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  use super::*;
  use crate::jwt::tests::{Signer, seconds};

  const PLACE: &str = "https://api.test/orders";

  fn proof(signer: &Signer, change: &Value) -> String {
    let mut claims = json!({
      "htm": "GET", "htu": PLACE, "iat": seconds(), "jti": "1", "ath": hash("token"),
    });
    let change = change.as_object().expect("an object").clone();
    claims.as_object_mut().expect("an object").extend(change);
    signer.sign_with(json!({"typ": "dpop+jwt", "jwk": signer.jwk()}), &claims)
  }

  fn check(claims: &Value, proof: Option<&str>, seen: &Seen) -> Result<(), Refusal> {
    let shown = Shown {
      proof,
      certificate: None,
      method: "GET",
      address: PLACE,
    };
    check_holder("token", claims, &shown, seen, SystemTime::now())
  }

  #[test]
  fn a_stolen_token_is_worth_nothing_without_its_key() {
    let (owner, thief) = (Signer::new("a"), Signer::new("b"));
    let claims = json!({"cnf": {"jkt": thumbprint(&owner.jwk())}});
    let seen = Seen::default();
    assert_eq!(check(&json!({}), None, &seen), Ok(()));
    let good = proof(&owner, &json!({}));
    assert_eq!(check(&claims, Some(&good), &seen), Ok(()));
    // Whoever saw the whole request can't send it again.
    assert_eq!(check(&claims, Some(&good), &seen), Err(Refusal::Replayed));
    assert_eq!(check(&claims, None, &seen), Err(Refusal::Proof));
    let other = proof(&thief, &json!({}));
    assert_eq!(check(&claims, Some(&other), &seen), Err(Refusal::Holder));
    for change in [
      json!({"htm": "POST"}),
      json!({"htu": "https://api.test/users"}),
      json!({"htu": "https://other.test/orders"}),
      json!({"iat": seconds() - 100}),
      json!({"iat": seconds() + 100}),
      json!({"ath": hash("another")}),
      json!({"ath": null}),
      json!({"jti": ""}),
    ] {
      let wrong = proof(&owner, &change);
      let refusal = check(&claims, Some(&wrong), &seen);
      assert_eq!(refusal, Err(Refusal::Proof), "{change}");
    }
    let later = proof(
      &owner,
      &json!({"jti": "2", "htu": "https://API.test:443/orders?a=1"}),
    );
    assert_eq!(check(&claims, Some(&later), &seen), Ok(()));
    let head = json!({"typ": "JWT", "jwk": owner.jwk()});
    let kind = owner.sign_with(head, &json!({}));
    assert_eq!(check(&claims, Some(&kind), &seen), Err(Refusal::Proof));
  }

  #[test]
  fn a_token_can_belong_to_a_certificate() {
    let claims = json!({"cnf": {"x5t#S256": hash("certificate")}});
    let check = |certificate: Option<&[u8]>| {
      let shown = Shown {
        certificate,
        ..Shown::default()
      };
      check_holder("t", &claims, &shown, &Seen::default(), SystemTime::now())
    };
    assert_eq!(check(Some(b"certificate")), Ok(()));
    assert_eq!(check(Some(b"other")), Err(Refusal::Holder));
    assert_eq!(check(None), Err(Refusal::Holder));
    let unknown = json!({"cnf": {"new": "x"}});
    let shown = Shown::default();
    let seen = Seen::default();
    let refusal = check_holder("t", &unknown, &shown, &seen, SystemTime::now());
    assert_eq!(refusal, Err(Refusal::Holder));
  }

  #[test]
  fn forgets_only_what_is_too_old_to_be_used() {
    let seen = Seen::default();
    let at = |seconds: u64| Duration::from_secs(1000 + seconds);
    assert!(seen.is_new("a".to_owned(), at(0)));
    assert!(!seen.is_new("a".to_owned(), at(119)));
    assert!(!seen.is_new("a".to_owned(), at(121)));
  }
}
