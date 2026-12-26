//! What all gateways of a cluster know, and nobody else.

use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{default_provider, sign::any_eddsa_type};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{
  CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{
  CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, PeerMisbehaved,
  ServerConfig, SignatureScheme,
};

/// Fewer characters can be guessed.
const SHORTEST: usize = 32;
const MOST_SECRETS: usize = 4;
/// What stands before an Ed25519 key in its usual form (RFC 8410).
const ED25519: [u8; 12] = [
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0,
];

/// The secrets of a file, one in each line. The first one counts, and the others are still good for
/// connections, so that a new one can come without a pause.
#[derive(Clone)]
pub struct Secrets(Vec<Vec<u8>>);

struct Length;

impl KeyType for Length {
  fn len(&self) -> usize {
    32
  }
}

impl Secrets {
  /// # Errors
  /// When the file can't be read, or a secret in it can be guessed.
  pub fn load(file: &Path) -> Result<Self, String> {
    let wrong = |why: String| format!("{}: {why}", file.display());
    let text = std::fs::read(file).map_err(|error| wrong(error.to_string()))?;
    Self::from_text(&text).map_err(|why| wrong(why.to_owned()))
  }

  pub(crate) fn from_text(text: &[u8]) -> Result<Self, &'static str> {
    let lines = text.split(|byte| *byte == b'\n').map(<[u8]>::trim_ascii);
    let all: Vec<_> = lines.filter(|line| !line.is_empty()).collect();
    if all.is_empty() || all.iter().any(|line| line.len() < SHORTEST) {
      return Err("the secret of a cluster needs at least 32 characters");
    }
    if all.len() > MOST_SECRETS {
      return Err("at most 4 secrets, the newest first");
    }
    Ok(Self(all.into_iter().map(<[u8]>::to_vec).collect()))
  }

  /// A key for one purpose. It tells nothing about the secret or about other keys.
  #[must_use]
  pub fn key(&self, purpose: &str) -> [u8; 32] {
    self
      .0
      .first()
      .map(|secret| derive(secret, purpose))
      .unwrap_or_default()
  }

  /// Each of them alone.
  pub(crate) fn each(&self) -> Vec<Self> {
    self.0.iter().map(|one| Self(vec![one.clone()])).collect()
  }

  /// The same key from each secret.
  pub(crate) fn keys(&self, purpose: &str) -> Vec<[u8; 32]> {
    self.0.iter().map(|one| derive(one, purpose)).collect()
  }
}

fn derive(secret: &[u8], purpose: &str) -> [u8; 32] {
  let mut key = [0; 32];
  let pseudorandom = Salt::new(HKDF_SHA256, b"limentin cluster").extract(secret);
  let purpose = [purpose.as_bytes()];
  let filled = pseudorandom.expand(&purpose, Length);
  // It only fails for keys that are far longer.
  let _ = filled.and_then(|filled| filled.fill(&mut key));
  key
}

/// Both sides have the same key pair, made from the secret. Whoever can sign with it knows the
/// secret, so there are no certificates, and nothing that ends.
#[derive(Debug)]
struct SameKey {
  known: Vec<Vec<u8>>,
  algorithms: WebPkiSupportedAlgorithms,
}

impl SameKey {
  fn check(&self, key: &CertificateDer<'_>) -> Result<(), Error> {
    if self.known.iter().any(|known| known.as_slice() == &**key) {
      Ok(())
    } else {
      Err(CertificateError::ApplicationVerificationFailure.into())
    }
  }

  fn check_signature(
    &self,
    message: &[u8],
    key: &CertificateDer<'_>,
    signature: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, Error> {
    let key = SubjectPublicKeyInfoDer::from(key.as_ref());
    verify_tls13_signature_with_raw_key(message, &key, signature, &self.algorithms)
  }
}

impl ServerCertVerifier for SameKey {
  fn verify_server_cert(
    &self,
    key: &CertificateDer<'_>,
    _: &[CertificateDer<'_>],
    _: &ServerName<'_>,
    _: &[u8],
    _: UnixTime,
  ) -> Result<ServerCertVerified, Error> {
    self.check(key).map(|()| ServerCertVerified::assertion())
  }

  fn verify_tls12_signature(
    &self,
    _: &[u8],
    _: &CertificateDer<'_>,
    _: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, Error> {
    Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into())
  }

  fn verify_tls13_signature(
    &self,
    message: &[u8],
    key: &CertificateDer<'_>,
    signature: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, Error> {
    self.check_signature(message, key, signature)
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    vec![SignatureScheme::ED25519]
  }

  fn requires_raw_public_keys(&self) -> bool {
    true
  }
}

impl ClientCertVerifier for SameKey {
  fn root_hint_subjects(&self) -> &[DistinguishedName] {
    &[]
  }

  fn verify_client_cert(
    &self,
    key: &CertificateDer<'_>,
    _: &[CertificateDer<'_>],
    _: UnixTime,
  ) -> Result<ClientCertVerified, Error> {
    self.check(key).map(|()| ClientCertVerified::assertion())
  }

  fn verify_tls12_signature(
    &self,
    _: &[u8],
    _: &CertificateDer<'_>,
    _: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, Error> {
    Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into())
  }

  fn verify_tls13_signature(
    &self,
    message: &[u8],
    key: &CertificateDer<'_>,
    signature: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, Error> {
    self.check_signature(message, key, signature)
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    vec![SignatureScheme::ED25519]
  }

  fn requires_raw_public_keys(&self) -> bool {
    true
  }
}

/// How a gateway shows the others that it is one of them.
pub struct Identity {
  pub server: Arc<ServerConfig>,
  pub client: Arc<ClientConfig>,
}

impl Identity {
  pub fn new(secrets: &Secrets) -> Result<Self, String> {
    let wrong = |error: &dyn std::fmt::Display| format!("cluster: {error}");
    let mut known = Vec::new();
    let mut own = None;
    for seed in secrets.keys("identity") {
      let pair = Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|error| wrong(&error))?;
      let public = [&ED25519, pair.public_key().as_ref()].concat();
      if own.is_none() {
        let document = pair.to_pkcs8().map_err(|error| wrong(&error))?;
        let key = PrivatePkcs8KeyDer::from(document.as_ref().to_vec());
        let key = any_eddsa_type(&key).map_err(|error| wrong(&error))?;
        let public = CertificateDer::from(public.clone());
        own = Some(Arc::new(CertifiedKey::new(vec![public], key)));
      }
      known.push(public);
    }
    let own = own.ok_or("cluster: no secret")?;
    let provider = Arc::new(default_provider());
    let same = Arc::new(SameKey {
      known,
      algorithms: provider.signature_verification_algorithms,
    });
    let server = ServerConfig::builder_with_provider(Arc::clone(&provider))
      .with_protocol_versions(&[&TLS13])
      .map_err(|error| wrong(&error))?
      .with_client_cert_verifier(Arc::clone(&same) as Arc<dyn ClientCertVerifier>)
      .with_cert_resolver(Arc::new(
        rustls::server::AlwaysResolvesServerRawPublicKeys::new(Arc::clone(&own)),
      ));
    let mut client = ClientConfig::builder_with_provider(provider)
      .with_protocol_versions(&[&TLS13])
      .map_err(|error| wrong(&error))?
      .dangerous()
      .with_custom_certificate_verifier(same)
      .with_client_cert_resolver(Arc::new(
        rustls::client::AlwaysResolvesClientRawPublicKeys::new(own),
      ));
    client.resumption = rustls::client::Resumption::disabled();
    Ok(Self {
      server: Arc::new(server),
      client: Arc::new(client),
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_key_says_nothing_about_another_one() {
    let secrets = Secrets(vec![vec![b'a'; 32], vec![b'b'; 32]]);
    assert_ne!(secrets.key("cookies"), secrets.key("tickets"));
    assert_eq!(secrets.key("cookies"), secrets.key("cookies"));
    let keys = secrets.keys("cookies");
    assert_eq!(keys.first(), Some(&secrets.key("cookies")));
    assert_ne!(keys.first(), keys.get(1));
  }

  #[test]
  fn refuses_a_secret_that_can_be_guessed() {
    let file = std::env::temp_dir().join(format!("limentin-secret-{}", std::process::id()));
    for (text, is_good) in [
      ("", false),
      ("short", false),
      ("0123456789abcdef0123456789abcdef\n", true),
      (
        "0123456789abcdef0123456789abcdef\n\nfedcba9876543210fedcba9876543210",
        true,
      ),
      ("0123456789abcdef0123456789abcdef\nshort", false),
    ] {
      std::fs::write(&file, text).expect("a file");
      assert_eq!(Secrets::load(&file).is_ok(), is_good, "{text}");
    }
    let _ = std::fs::remove_file(file);
  }
}
