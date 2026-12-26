//! Signed tokens (JWT), read with distrust: nothing in one counts before its signature and its
//! purpose are checked. The rules are those of RFC 8725 and its successor.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use limentin_config::Algorithm;
use serde_json::Value;

use crate::keys::Key;

/// Longer ones are refused. The largest post-quantum signature has about 6 KB as text.
const LONGEST: usize = 32 * 1024;

/// Why a token isn't good. The client hears it, so it says nothing that only we know.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
  Missing,
  Malformed,
  Algorithm,
  UnknownKey,
  Signature,
  Expired,
  NotYet,
  Issuer,
  Audience,
  Kind,
  /// It belongs to somebody else's key or certificate.
  Holder,
  Proof,
  Replayed,
}

impl fmt::Display for Refusal {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Missing => "there is no token",
      Self::Malformed => "this is no token",
      Self::Algorithm => "its algorithm is not accepted",
      Self::UnknownKey => "nobody knows its key",
      Self::Signature => "its signature is wrong",
      Self::Expired => "it has expired",
      Self::NotYet => "it is not valid yet",
      Self::Issuer => "it is from somebody else",
      Self::Audience => "it is for somebody else",
      Self::Kind => "it is another kind of token",
      Self::Holder => "it belongs to somebody else",
      Self::Proof => "the proof that it is yours is missing or wrong",
      Self::Replayed => "the proof that it is yours was used before",
    })
  }
}

/// A token whose signature nobody has checked yet.
#[derive(Debug)]
pub struct Unchecked<'a> {
  pub head: Value,
  claims: Value,
  pub algorithm: Option<Algorithm>,
  signed: &'a str,
  signature: Vec<u8>,
}

fn part(text: &str) -> Option<Vec<u8>> {
  // It refuses padding, spaces and everything else that would let one token have two spellings.
  BASE64_URL_SAFE_NO_PAD.decode(text).ok()
}

fn object(text: &str) -> Option<Value> {
  let value: Value = serde_json::from_slice(&part(text)?).ok()?;
  value.is_object().then_some(value)
}

impl<'a> Unchecked<'a> {
  pub fn read(text: &'a str) -> Result<Self, Refusal> {
    if text.len() > LONGEST {
      return Err(Refusal::Malformed);
    }
    let read = || {
      let (signed, signature) = text.rsplit_once('.')?;
      let (head, claims) = signed.split_once('.')?;
      if claims.contains('.') {
        return None;
      }
      Some((object(head)?, object(claims)?, signed, part(signature)?))
    };
    let (head, claims, signed, signature) = read().ok_or(Refusal::Malformed)?;
    if head.get("crit").is_some() {
      // Something that has to be understood, and we don't.
      return Err(Refusal::Malformed);
    }
    let algorithm = head.get("alg").and_then(Value::as_str);
    Ok(Self {
      algorithm: algorithm.and_then(Algorithm::parse),
      head,
      claims,
      signed,
      signature,
    })
  }

  #[must_use]
  pub fn key_id(&self) -> Option<&str> {
    self.head.get("kid")?.as_str()
  }

  /// The algorithm, if it is one of these.
  pub fn algorithm_of(&self, allowed: &[Algorithm]) -> Result<Algorithm, Refusal> {
    let is_allowed = |one: &Algorithm| allowed.contains(one);
    self.algorithm.filter(is_allowed).ok_or(Refusal::Algorithm)
  }

  /// The values in the token, if one of the keys made its signature.
  pub fn verify<'k>(
    self,
    algorithm: Algorithm,
    keys: impl Iterator<Item = &'k Key>,
  ) -> Result<Value, Refusal> {
    let mut fits = keys.filter(|key| key.fits(algorithm)).peekable();
    if fits.peek().is_none() {
      return Err(Refusal::UnknownKey);
    }
    if fits.any(|key| key.verify(algorithm, self.signed.as_bytes(), &self.signature)) {
      Ok(self.claims)
    } else {
      Err(Refusal::Signature)
    }
  }
}

/// What a token has to say, besides having a good signature.
#[derive(Clone, Copy, Debug)]
pub struct Demands<'a> {
  pub issuer: &'a str,
  /// Empty: nobody looks.
  pub audience: &'a [String],
  pub leeway: Duration,
  pub now: SystemTime,
}

impl Demands<'_> {
  pub fn check(&self, claims: &Value) -> Result<(), Refusal> {
    if claims.get("iss").and_then(Value::as_str) != Some(self.issuer) {
      return Err(Refusal::Issuer);
    }
    let is_ours = |name: &Value| {
      name
        .as_str()
        .is_some_and(|name| self.audience.iter().any(|own| own == name))
    };
    let is_for_us = match claims.get("aud") {
      Some(Value::Array(names)) => names.iter().any(is_ours),
      Some(name) => is_ours(name),
      None => false,
    };
    if !is_for_us && !self.audience.is_empty() {
      return Err(Refusal::Audience);
    }
    let now = self.now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (now, leeway) = (now.as_secs_f64(), self.leeway.as_secs_f64());
    // A token for ever is a mistake that nobody could take back.
    let expires = claims.get("exp").and_then(Value::as_f64);
    if expires.is_none_or(|expires| now >= expires + leeway) {
      return Err(Refusal::Expired);
    }
    for name in ["nbf", "iat"] {
      let Some(time) = claims.get(name) else {
        continue;
      };
      let time = time.as_f64().ok_or(Refusal::Malformed)?;
      if now + leeway < time {
        return Err(Refusal::NotYet);
      }
    }
    Ok(())
  }
}

/// Whether the head says that it is this kind of token. `at+jwt` and `application/at+jwt` are the
/// same.
#[must_use]
pub fn is_kind(head: &Value, wanted: &str) -> bool {
  let short = |name: &str| {
    let name = name.to_ascii_lowercase();
    name
      .strip_prefix("application/")
      .unwrap_or(&name)
      .to_owned()
  };
  let kind = head.get("typ").and_then(Value::as_str);
  kind.is_some_and(|kind| short(kind) == short(wanted))
}

/// `realm.roles.0` in `{"realm": {"roles": ["admin"]}}`, as a text.
#[must_use]
pub fn name_in(claims: &Value, path: &[String]) -> Option<String> {
  let found = path
    .iter()
    .try_fold(claims, |value, step| value.get(step))?;
  match found {
    Value::String(text) if !text.is_empty() => Some(text.clone()),
    Value::Number(number) => Some(number.to_string()),
    _ => None,
  }
}

#[cfg(test)]
pub mod tests {
  use aws_lc_rs::rand::SystemRandom;
  use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
  use serde_json::json;

  use super::*;

  pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
  }

  /// Somebody who signs tokens with ES256.
  pub struct Signer(EcdsaKeyPair, String);

  impl Signer {
    pub fn new(id: &str) -> Self {
      let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("a key");
      Self(pair, id.to_owned())
    }

    pub fn jwk(&self) -> Value {
      let point = self.0.public_key().as_ref();
      let half = |from: usize| encode(point.get(from..from + 32).expect("a half"));
      json!({"kty": "EC", "crv": "P-256", "kid": self.1, "x": half(1), "y": half(33)})
    }

    pub fn key(&self) -> Key {
      Key::from_jwk(&self.jwk()).expect("a key")
    }

    pub fn sign_with(&self, mut head: Value, claims: &Value) -> String {
      let head = head.as_object_mut().expect("an object");
      head.entry("alg").or_insert(json!("ES256"));
      head.entry("kid").or_insert(json!(self.1));
      let head = Value::from(head.clone());
      let signed = format!(
        "{}.{}",
        encode(head.to_string()),
        encode(claims.to_string())
      );
      let random = SystemRandom::new();
      let signature = self
        .0
        .sign(&random, signed.as_bytes())
        .expect("a signature");
      format!("{signed}.{}", encode(signature))
    }

    pub fn sign(&self, claims: &Value) -> String {
      self.sign_with(json!({}), claims)
    }
  }

  pub fn seconds() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.expect("a time").as_secs()
  }

  fn verify(text: &str, keys: &[Key]) -> Result<Value, Refusal> {
    let token = Unchecked::read(text)?;
    let algorithm = token.algorithm_of(&Algorithm::all(false))?;
    token.verify(algorithm, keys.iter())
  }

  #[test]
  fn only_the_whole_token_with_its_own_signature_is_good() {
    let (signer, other) = (Signer::new("a"), Signer::new("a"));
    let claims = json!({"sub": "kim", "admin": false});
    let good = signer.sign(&claims);
    let keys = [signer.key()];
    assert_eq!(verify(&good, &keys), Ok(claims));
    assert_eq!(verify(&good, &[other.key()]), Err(Refusal::Signature));
    assert_eq!(verify(&good, &[]), Err(Refusal::UnknownKey));

    let parts: Vec<&str> = good.split('.').collect();
    let [head, body, signature] = parts.as_slice() else {
      panic!("three parts");
    };
    let more = encode(r#"{"sub":"kim","admin":true}"#);
    let changed = format!("{head}.{more}.{signature}");
    assert_eq!(verify(&changed, &keys), Err(Refusal::Signature));
    for broken in [
      String::new(),
      format!("{head}.{body}"),
      format!("{good}.x"),
      format!("{good}="),
      format!(" {good}"),
      format!("{head}.{body}."),
      format!("{head}..{signature}"),
      format!("{}.{body}.{signature}", encode("[]")),
      format!("{}.{body}.{signature}", encode("{\"alg\":")),
      "a".repeat(LONGEST + 1),
    ] {
      let refusal = verify(&broken, &keys).expect_err("broken");
      assert!(
        matches!(refusal, Refusal::Malformed | Refusal::Signature),
        "{broken}: {refusal:?}"
      );
    }
    for end in 0..good.len() {
      assert!(verify(good.get(..end).expect("a start"), &keys).is_err());
    }
  }

  #[test]
  fn the_token_doesnt_choose_how_it_is_checked() {
    let signer = Signer::new("a");
    let keys = [signer.key()];
    for alg in ["none", "None", "HS256", "es256", ""] {
      let token = signer.sign_with(json!({"alg": alg}), &json!({}));
      assert_eq!(verify(&token, &keys), Err(Refusal::Algorithm), "{alg}");
    }
    // The same key, with another algorithm of the list.
    let token = signer.sign_with(json!({"alg": "RS256"}), &json!({}));
    assert_eq!(verify(&token, &keys), Err(Refusal::UnknownKey));
    let token = signer.sign_with(json!({"crit": ["b64"], "b64": false}), &json!({}));
    assert_eq!(verify(&token, &keys), Err(Refusal::Malformed));
  }

  #[test]
  fn looks_at_who_it_is_for_and_when() {
    let now = UNIX_EPOCH + Duration::from_secs(1000);
    let demands = Demands {
      issuer: "https://id.test",
      audience: &["shop".to_owned()],
      leeway: Duration::from_secs(30),
      now,
    };
    let check = |change: Value| {
      let mut claims = json!({"iss": "https://id.test", "aud": ["x", "shop"], "exp": 1100});
      let (claims_map, change) = (claims.as_object_mut(), change.as_object());
      claims_map
        .expect("an object")
        .extend(change.expect("an object").clone());
      demands.check(&claims)
    };
    assert_eq!(check(json!({})), Ok(()));
    assert_eq!(
      check(json!({"aud": "shop", "nbf": 1020, "iat": 990.5})),
      Ok(())
    );
    assert_eq!(check(json!({"exp": 971})), Ok(()));
    assert_eq!(check(json!({"exp": 970})), Err(Refusal::Expired));
    assert_eq!(check(json!({"exp": null})), Err(Refusal::Expired));
    assert_eq!(check(json!({"exp": "1100"})), Err(Refusal::Expired));
    assert_eq!(check(json!({"nbf": 1031})), Err(Refusal::NotYet));
    assert_eq!(check(json!({"iat": 5000})), Err(Refusal::NotYet));
    assert_eq!(check(json!({"nbf": "soon"})), Err(Refusal::Malformed));
    assert_eq!(check(json!({"aud": "shop2"})), Err(Refusal::Audience));
    assert_eq!(check(json!({"aud": null})), Err(Refusal::Audience));
    for issuer in ["https://id.test/", "https://ID.test", ""] {
      assert_eq!(check(json!({"iss": issuer})), Err(Refusal::Issuer));
    }
  }

  #[test]
  fn a_kind_has_two_spellings() {
    assert!(is_kind(&json!({"typ": "application/AT+jwt"}), "at+jwt"));
    assert!(!is_kind(&json!({"typ": "JWT"}), "at+jwt"));
    assert!(!is_kind(&json!({}), "at+jwt"));
  }
}
