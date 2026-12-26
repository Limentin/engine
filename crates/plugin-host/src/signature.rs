use std::path::{Path, PathBuf};

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;

/// What stands before the 32 bytes of an Ed25519 key in a file of `openssl` (RFC 8410).
const START: [u8; 12] = [
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The file with the signature of a plugin.
pub fn beside(file: &Path) -> PathBuf {
  let mut name = file.as_os_str().to_owned();
  name.push(".sig");
  name.into()
}

/// Checks that one of the signers signed this content.
pub fn check(file: &Path, content: &[u8], signers: &[PathBuf]) -> Result<(), String> {
  let named = |file: &Path, error: &dyn std::fmt::Display| format!("{}: {error}", file.display());
  let signature_file = beside(file);
  let signature = std::fs::read(&signature_file).map_err(|error| named(&signature_file, &error))?;
  let signature = if signature.len() == 64 {
    signature
  } else {
    let text = signature.trim_ascii();
    let decoded = BASE64_STANDARD.decode(text);
    decoded.map_err(|_| named(&signature_file, &"this is no Ed25519 signature"))?
  };
  for signer in signers {
    let text = std::fs::read_to_string(signer).map_err(|error| named(signer, &error))?;
    let key = read_key(&text).ok_or_else(|| {
      let text = "this is no public Ed25519 key, as `openssl pkey -pubout` writes it";
      named(signer, &text)
    })?;
    if UnparsedPublicKey::new(&ED25519, key)
      .verify(content, &signature)
      .is_ok()
    {
      return Ok(());
    }
  }
  Err(named(file, &"none of plugin_signers signed it like this"))
}

fn read_key(pem: &str) -> Option<[u8; 32]> {
  let (_, rest) = pem.split_once("-----BEGIN PUBLIC KEY-----")?;
  let (text, _) = rest.split_once("-----END PUBLIC KEY-----")?;
  let text: String = text.split_ascii_whitespace().collect();
  let bytes = BASE64_STANDARD.decode(text).ok()?;
  bytes.strip_prefix(&START)?.try_into().ok()
}

#[cfg(test)]
mod tests {
  use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

  use super::*;

  #[test]
  fn only_what_a_signer_signed_is_good() {
    let folder = std::env::temp_dir().join(format!("limentin-signature-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    let write = |name: &str, content: &[u8]| {
      let file = folder.join(name);
      std::fs::write(&file, content).expect("a file");
      file
    };
    let key = Ed25519KeyPair::generate().expect("a key");
    let encoded = BASE64_STANDARD.encode([&START[..], key.public_key().as_ref()].concat());
    let pem = format!("-----BEGIN PUBLIC KEY-----\n{encoded}\n-----END PUBLIC KEY-----\n");
    let signer = [write("me.pem", pem.as_bytes())];
    let file = folder.join("plugin.wasm");
    let missing = check(&file, b"code", &signer).expect_err("no signature");
    assert!(missing.contains("plugin.wasm.sig"), "{missing}");
    let signature = key.sign(b"code");
    write("plugin.wasm.sig", signature.as_ref());
    assert_eq!(check(&file, b"code", &signer), Ok(()));
    assert!(check(&file, b"other", &signer).is_err());
    let text = format!("{}\n", BASE64_STANDARD.encode(signature.as_ref()));
    write("plugin.wasm.sig", text.as_bytes());
    assert_eq!(check(&file, b"code", &signer), Ok(()));
    write("plugin.wasm.sig", b"x");
    assert!(check(&file, b"code", &signer).is_err());
    let _ = std::fs::remove_dir_all(folder);
  }

  #[test]
  fn other_keys_are_refused() {
    let short = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----";
    for text in ["", "-----BEGIN PUBLIC KEY-----", short] {
      assert_eq!(read_key(text), None, "{text:?}");
    }
  }
}
