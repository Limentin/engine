//! The keys behind the signatures of tokens.

use aws_lc_rs::hmac;
use aws_lc_rs::signature::{self, RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use limentin_config::Algorithm;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// More keys than this of one issuer are a mistake, and each could mean one more check.
const MOST: usize = 100;
/// A shorter secret can be guessed.
const SHORTEST_SECRET: usize = 32;

/// One key, with the only things that it may do.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Key {
  pub id: Option<String>,
  /// The only algorithm that its owner uses it for.
  only: Option<Algorithm>,
  kind: Kind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Kind {
  Rsa { n: Vec<u8>, e: Vec<u8> },
  P256(Vec<u8>),
  P384(Vec<u8>),
  P521(Vec<u8>),
  Ed25519(Vec<u8>),
  MlDsa(Algorithm, Vec<u8>),
  Secret(Vec<u8>),
}

fn bytes(jwk: &Value, name: &str) -> Option<Vec<u8>> {
  let text = jwk.get(name)?.as_str()?;
  BASE64_URL_SAFE_NO_PAD.decode(text).ok()
}

/// A number without the zeros in front that some programs write.
fn number(jwk: &Value, name: &str) -> Option<Vec<u8>> {
  let bytes = bytes(jwk, name)?;
  let start = bytes.iter().position(|byte| *byte != 0)?;
  bytes.get(start..).map(<[u8]>::to_vec)
}

fn point(jwk: &Value, size: usize) -> Option<Vec<u8>> {
  let (x, y) = (bytes(jwk, "x")?, bytes(jwk, "y")?);
  (x.len() == size && y.len() == size).then(|| [&[4], x.as_slice(), &y].concat())
}

impl Key {
  /// A public key as JSON (RFC 7517). `None` for one that we can't use, or that isn't for
  /// signatures.
  #[must_use]
  pub fn from_jwk(jwk: &Value) -> Option<Self> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    let is_for_signatures = text("use").is_none_or(|purpose| purpose == "sig");
    let may_verify = jwk
      .get("key_ops")
      .and_then(Value::as_array)
      .is_none_or(|all| all.iter().any(|one| one == "verify"));
    if !is_for_signatures || !may_verify {
      return None;
    }
    let only = text("alg").map(Algorithm::parse);
    let kind = match (text("kty")?, text("crv")) {
      ("RSA", _) => Kind::Rsa {
        n: number(jwk, "n")?,
        e: number(jwk, "e")?,
      },
      ("EC", Some("P-256")) => Kind::P256(point(jwk, 32)?),
      ("EC", Some("P-384")) => Kind::P384(point(jwk, 48)?),
      ("EC", Some("P-521")) => Kind::P521(point(jwk, 66)?),
      ("OKP", Some("Ed25519")) => Kind::Ed25519(bytes(jwk, "x")?),
      ("AKP", _) => match only? {
        Some(one @ (Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87)) => {
          Kind::MlDsa(one, bytes(jwk, "pub")?)
        }
        _ => return None,
      },
      _ => return None,
    };
    Some(Self {
      id: text("kid").map(str::to_owned),
      only: match only {
        None => None,
        // For an algorithm that we don't have.
        Some(None) => return None,
        Some(only) => only,
      },
      kind,
    })
  }

  /// A secret that both sides know.
  ///
  /// # Errors
  /// When it is so short that somebody could guess it.
  pub fn from_secret(secret: &[u8]) -> Result<Self, String> {
    if secret.len() < SHORTEST_SECRET {
      return Err(format!(
        "the secret needs at least {SHORTEST_SECRET} random letters"
      ));
    }
    Ok(Self {
      id: None,
      only: None,
      kind: Kind::Secret(secret.to_vec()),
    })
  }

  /// Whether it may be used like this.
  #[must_use]
  pub fn fits(&self, algorithm: Algorithm) -> bool {
    use Algorithm as A;
    if self.only.is_some_and(|only| only != algorithm) {
      return false;
    }
    match &self.kind {
      Kind::Rsa { .. } => matches!(
        algorithm,
        A::Rs256 | A::Rs384 | A::Rs512 | A::Ps256 | A::Ps384 | A::Ps512
      ),
      Kind::P256(_) => algorithm == A::Es256,
      Kind::P384(_) => algorithm == A::Es384,
      Kind::P521(_) => algorithm == A::Es512,
      Kind::Ed25519(_) => algorithm == A::Ed25519,
      Kind::MlDsa(own, _) => algorithm == *own,
      Kind::Secret(_) => algorithm.is_shared(),
    }
  }

  /// Whether the owner of this key made the signature. RSA keys need at least 2048 bits.
  #[must_use]
  pub fn verify(&self, algorithm: Algorithm, message: &[u8], signature: &[u8]) -> bool {
    use Algorithm as A;
    if !self.fits(algorithm) {
      return false;
    }
    let plain: (&'static dyn signature::VerificationAlgorithm, &Vec<u8>) = match &self.kind {
      Kind::Rsa { n, e } => {
        let how: &RsaParameters = match algorithm {
          A::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
          A::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
          A::Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
          A::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
          A::Ps384 => &signature::RSA_PSS_2048_8192_SHA384,
          _ => &signature::RSA_PSS_2048_8192_SHA512,
        };
        let key = RsaPublicKeyComponents { n, e };
        return key.verify(how, message, signature).is_ok();
      }
      Kind::Secret(secret) => {
        let how = match algorithm {
          A::Hs256 => hmac::HMAC_SHA256,
          A::Hs384 => hmac::HMAC_SHA384,
          _ => hmac::HMAC_SHA512,
        };
        let key = hmac::Key::new(how, secret);
        return hmac::verify(&key, message, signature).is_ok();
      }
      Kind::P256(point) => (&signature::ECDSA_P256_SHA256_FIXED, point),
      Kind::P384(point) => (&signature::ECDSA_P384_SHA384_FIXED, point),
      Kind::P521(point) => (&signature::ECDSA_P521_SHA512_FIXED, point),
      Kind::Ed25519(point) => (&signature::ED25519, point),
      Kind::MlDsa(A::MlDsa44, key) => (&signature::ML_DSA_44, key),
      Kind::MlDsa(A::MlDsa65, key) => (&signature::ML_DSA_65, key),
      Kind::MlDsa(_, key) => (&signature::ML_DSA_87, key),
    };
    let (how, key) = plain;
    UnparsedPublicKey::new(how, key)
      .verify(message, signature)
      .is_ok()
  }
}

/// All keys of an issuer. Those that we can't use are left out.
///
/// # Errors
/// When it is no set of keys, or none of them can be used.
pub fn read_keys(text: &[u8]) -> Result<Vec<Key>, String> {
  let set: Value = serde_json::from_slice(text).map_err(|_| "it is no JSON")?;
  let keys = set.get("keys").and_then(Value::as_array);
  let keys = keys.ok_or("it has no list of keys")?;
  if keys.len() > MOST {
    return Err(format!("it has more than {MOST} keys"));
  }
  let keys: Vec<Key> = keys.iter().filter_map(Key::from_jwk).collect();
  if keys.is_empty() {
    return Err("it has no key that is good for signatures".to_owned());
  }
  Ok(keys)
}

/// The fingerprint of a public key (RFC 7638).
#[must_use]
pub fn thumbprint(jwk: &Value) -> Option<String> {
  let names: &[&str] = match jwk.get("kty")?.as_str()? {
    "RSA" => &["e", "kty", "n"],
    "EC" => &["crv", "kty", "x", "y"],
    "OKP" => &["crv", "kty", "x"],
    "AKP" => &["alg", "kty", "pub"],
    _ => return None,
  };
  let mut parts = Vec::new();
  for name in names {
    let value = Value::from(jwk.get(*name)?.as_str()?);
    parts.push(format!("\"{name}\":{value}"));
  }
  Some(hash(format!("{{{}}}", parts.join(","))))
}

/// SHA-256 as it stands in tokens.
#[must_use]
pub fn hash(bytes: impl AsRef<[u8]>) -> String {
  BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
  use aws_lc_rs::rand::SystemRandom;
  use aws_lc_rs::rsa::KeySize;
  use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, PqdsaKeyPair, RsaKeyPair};
  use serde_json::json;

  use super::*;

  fn encode(bytes: impl AsRef<[u8]>) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
  }

  #[test]
  fn knows_rsa_but_no_short_one() {
    let test = |size: KeySize| {
      let pair = RsaKeyPair::generate(size).expect("a key");
      let public = pair.public_key();
      let n = public.modulus().big_endian_without_leading_zero().to_vec();
      let e = public.exponent().big_endian_without_leading_zero().to_vec();
      // Some programs write a zero in front.
      let n = [&[0], n.as_slice()].concat();
      let jwk = json!({"kty": "RSA", "n": encode(n), "e": encode(e)});
      let key = Key::from_jwk(&jwk).expect("a key");
      let mut signature = vec![0; public.modulus_len()];
      let random = SystemRandom::new();
      let sign = pair.sign(
        &signature::RSA_PKCS1_SHA256,
        &random,
        b"text",
        &mut signature,
      );
      sign.expect("a signature");
      assert!(key.verify(Algorithm::Rs256, b"text", &signature));
      assert!(!key.verify(Algorithm::Rs256, b"texts", &signature));
      assert!(!key.verify(Algorithm::Ps256, b"text", &signature));
      assert!(!key.verify(Algorithm::Es256, b"text", &signature));
      let mut only = jwk.clone();
      only["alg"] = json!("PS256");
      let only = Key::from_jwk(&only).expect("a key");
      assert!(!only.verify(Algorithm::Rs256, b"text", &signature));
    };
    test(KeySize::Rsa2048);
    // 512 bits.
    let small = json!({"kty": "RSA", "n": encode([255; 64]), "e": "AQAB"});
    let small = Key::from_jwk(&small).expect("a key");
    assert!(!small.verify(Algorithm::Rs256, b"text", &[0; 64]));
  }

  #[test]
  fn knows_ed25519_and_post_quantum_signatures() {
    let pair = Ed25519KeyPair::generate().expect("a key");
    let jwk = json!({"kty": "OKP", "crv": "Ed25519", "x": encode(pair.public_key())});
    let key = Key::from_jwk(&jwk).expect("a key");
    let signature = pair.sign(b"text");
    assert!(key.verify(Algorithm::Ed25519, b"text", signature.as_ref()));
    assert!(!key.verify(Algorithm::Ed25519, b"text!", signature.as_ref()));

    let pair = PqdsaKeyPair::generate(&signature::ML_DSA_65_SIGNING).expect("a key");
    let public = pair.public_key();
    let jwk = json!({"kty": "AKP", "alg": "ML-DSA-65", "pub": encode(public.as_ref())});
    let key = Key::from_jwk(&jwk).expect("a key");
    let mut signature = vec![0; signature::ML_DSA_65_SIGNING.signature_len()];
    let length = pair.sign(b"text", &mut signature).expect("a signature");
    signature.truncate(length);
    assert!(key.verify(Algorithm::MlDsa65, b"text", &signature));
    assert!(!key.verify(Algorithm::MlDsa65, b"text!", &signature));
    assert!(!key.verify(Algorithm::MlDsa87, b"text", &signature));
    let mut without = jwk.clone();
    without.as_object_mut().expect("an object").remove("alg");
    assert_eq!(Key::from_jwk(&without), None, "alg is needed here");
  }

  #[test]
  fn takes_only_keys_for_signatures() {
    let jwk = json!({"kty": "EC", "crv": "P-256", "x": encode([1; 32]), "y": encode([2; 32])});
    let with = |name: &str, value: Value| {
      let mut jwk = jwk.clone();
      jwk[name] = value;
      Key::from_jwk(&jwk).is_some()
    };
    assert!(with("use", json!("sig")) && with("key_ops", json!(["verify"])));
    assert!(!with("use", json!("enc")) && !with("key_ops", json!(["encrypt"])));
    assert!(!with("alg", json!("ES256K")) && !with("x", json!(encode([1; 31]))));
    assert!(!with("kty", json!("oct")));
    let set = |keys: Value| read_keys(json!({ "keys": keys }).to_string().as_bytes());
    assert_eq!(
      set(json!([jwk, {"kty": "new"}])).map(|all| all.len()),
      Ok(1)
    );
    assert!(set(json!([])).is_err() && read_keys(b"{}").is_err() && read_keys(b"{").is_err());
    assert!(set(vec![jwk; MOST + 1].into()).is_err());
  }

  #[test]
  fn makes_the_fingerprint_of_the_rfc() {
    // The example of RFC 7638.
    let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
    let jwk = json!({"kty": "RSA", "n": n, "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"});
    let print = thumbprint(&jwk);
    let wanted = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
    assert_eq!(print.as_deref(), Some(wanted));
  }

  #[test]
  fn a_secret_has_to_be_long() {
    assert!(Key::from_secret(b"password").is_err());
    let key = Key::from_secret(&[7; 32]).expect("a key");
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &[7; 32]), b"text");
    assert!(key.verify(Algorithm::Hs256, b"text", tag.as_ref()));
    assert!(!key.verify(Algorithm::Hs512, b"text", tag.as_ref()));
  }
}
