use std::sync::Arc;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use http::HeaderValue;
use limentin_tls::{Certificate, Identity};

/// What the TLS handshake said about a client.
#[derive(Clone)]
pub struct TlsFacts {
  /// The host it wanted to reach, lowercase.
  pub host: Option<String>,
  /// The certificates that it may have got for that.
  pub certificates: Vec<Arc<Certificate>>,
  /// `1.2` or `1.3`.
  pub version: &'static str,
  /// What both sides agreed to speak.
  pub alpn: Option<String>,
  /// Whether a quantum computer can't find its keys.
  pub post_quantum: bool,
  /// Its own certificate, ready for a header.
  pub client: Option<HeaderValue>,
  pub identity: Option<Identity>,
}

impl TlsFacts {
  /// Whether requests for this host may use the connection. A browser may use one for several
  /// hosts, but only those that the certificate names. Everything else is a request that was meant
  /// for somebody else.
  #[must_use]
  pub fn is_for(&self, host: &str) -> bool {
    let Some(asked) = &self.host else {
      return true;
    };
    let covers = |certificate: &Arc<Certificate>| certificate.covers(host);
    asked == host || self.certificates.iter().any(covers)
  }

  /// Of a client as they usually are.
  #[must_use]
  pub fn imagined(host: &str) -> Self {
    Self {
      host: Some(host.to_ascii_lowercase()),
      certificates: Vec::new(),
      version: "1.3",
      alpn: None,
      post_quantum: true,
      client: None,
      identity: None,
    }
  }
}

/// The value of the `Client-Cert` header (RFC 9440).
#[must_use]
pub fn certificate_header(certificate: &[u8]) -> Option<HeaderValue> {
  HeaderValue::from_str(&format!(":{}:", BASE64_STANDARD.encode(certificate))).ok()
}
