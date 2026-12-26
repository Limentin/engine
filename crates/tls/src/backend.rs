use std::sync::Arc;

use limentin_config::{PoolTls, StartTls};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

use crate::certificate::{read_chain, read_key};
use crate::counts::Counts;
use crate::listener::{Stamp, stamp};
use crate::{believing_only_post_quantum, provider, versions, wrong};

/// TLS to the servers of a pool.
pub struct BackendTls {
  offers_http2: Arc<ClientConfig>,
  http1: Arc<ClientConfig>,
  http3: Arc<ClientConfig>,
  streams: Arc<ClientConfig>,
  name: Option<ServerName<'static>>,
  pub counts: Arc<Counts>,
  made_from: (PoolTls, Vec<Option<Stamp>>),
}

impl BackendTls {
  /// # Errors
  /// Says which file is wrong.
  pub fn load(tls: &PoolTls, before: Option<&Self>) -> Result<Self, String> {
    let mut provider = provider(tls.post_quantum);
    if tls.post_quantum_certificates {
      provider = Arc::new(believing_only_post_quantum(&provider));
    }
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
      .with_protocol_versions(versions(tls.min_version))
      .map_err(|error| error.to_string())?;
    let builder = if tls.verify {
      builder.with_root_certificates(authorities(tls)?)
    } else {
      builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
    };
    let http1 = match &tls.client {
      None => builder.with_no_client_auth(),
      Some((certificate, key)) => builder
        .with_client_auth_cert(read_chain(certificate)?, read_key(key)?)
        .map_err(|error| wrong(key, &error))?,
    };
    let mut offers_http2 = http1.clone();
    offers_http2.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut http3 = http1.clone();
    http3.alpn_protocols = vec![b"h3".to_vec()];
    let mut streams = http1.clone();
    streams.alpn_protocols = in_bytes(&tls.alpn);
    Ok(Self {
      http3: Arc::new(http3),
      streams: Arc::new(streams),
      http1: Arc::new(http1),
      offers_http2: Arc::new(offers_http2),
      name: tls.name.as_deref().map(server_name).transpose()?,
      counts: before
        .map(|before| Arc::clone(&before.counts))
        .unwrap_or_default(),
      made_from: made_from(tls),
    })
  }

  #[must_use]
  pub fn config(&self, http2: bool) -> &Arc<ClientConfig> {
    if http2 {
      &self.offers_http2
    } else {
      &self.http1
    }
  }

  /// For QUIC, which always has TLS 1.3.
  #[must_use]
  pub fn http3(&self) -> &Arc<ClientConfig> {
    &self.http3
  }

  /// For connections that aren't about HTTP.
  #[must_use]
  pub fn for_streams(&self) -> &Arc<ClientConfig> {
    &self.streams
  }

  /// What the servers want to hear before TLS starts.
  #[must_use]
  pub fn start(&self) -> Option<StartTls> {
    self.made_from.0.start
  }

  /// The name that the certificate of a server must have.
  ///
  /// # Errors
  /// When `host` can't be in a certificate.
  pub fn name(&self, host: &str) -> Result<ServerName<'static>, String> {
    self.name.clone().map_or_else(|| server_name(host), Ok)
  }

  /// Whether connections made by one are as good as those made by the other.
  #[must_use]
  pub fn is_like(&self, other: &Self) -> bool {
    self.made_from == other.made_from
  }
}

pub fn in_bytes(names: &[String]) -> Vec<Vec<u8>> {
  names.iter().map(|name| name.as_bytes().to_vec()).collect()
}

fn made_from(tls: &PoolTls) -> (PoolTls, Vec<Option<Stamp>>) {
  let mut files: Vec<_> = tls.authorities.iter().collect();
  if let Some((certificate, key)) = &tls.client {
    files.extend([certificate, key]);
  }
  (tls.clone(), files.into_iter().map(stamp).collect())
}

fn server_name(host: &str) -> Result<ServerName<'static>, String> {
  let host = host.trim_start_matches('[').trim_end_matches(']');
  ServerName::try_from(host.to_owned()).map_err(|_| format!("{host} can't be in a certificate"))
}

fn authorities(tls: &PoolTls) -> Result<RootCertStore, String> {
  let mut store = RootCertStore::empty();
  if let Some(path) = &tls.authorities {
    for authority in read_chain(path)? {
      store.add(authority).map_err(|error| wrong(path, &error))?;
    }
    return Ok(store);
  }
  // Some systems have a few that nobody can read.
  store.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
  if store.is_empty() {
    return Err("this system trusts no authority, so name them in tls authorities".to_owned());
  }
  Ok(store)
}

/// For `verify = false`: the traffic is encrypted, but nobody knows for whom.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
  fn verify_server_cert(
    &self,
    _: &CertificateDer<'_>,
    _: &[CertificateDer<'_>],
    _: &ServerName<'_>,
    _: &[u8],
    _: UnixTime,
  ) -> Result<ServerCertVerified, Error> {
    Ok(ServerCertVerified::assertion())
  }

  fn verify_tls12_signature(
    &self,
    message: &[u8],
    certificate: &CertificateDer<'_>,
    signed: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, Error> {
    let algorithms = &self.0.signature_verification_algorithms;
    verify_tls12_signature(message, certificate, signed, algorithms)
  }

  fn verify_tls13_signature(
    &self,
    message: &[u8],
    certificate: &CertificateDer<'_>,
    signed: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, Error> {
    let algorithms = &self.0.signature_verification_algorithms;
    verify_tls13_signature(message, certificate, signed, algorithms)
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    self.0.signature_verification_algorithms.supported_schemes()
  }
}

#[cfg(test)]
mod tests {
  use limentin_config::{PostQuantum, TlsVersion};
  use rustls::{ClientConnection, ServerConnection};

  use super::*;
  use crate::listener::testing::{Files, config, only};
  use crate::{Handshakes, Tls};

  fn tls(files: &Files, post_quantum: PostQuantum) -> PoolTls {
    PoolTls {
      name: Some("a.com".to_owned()),
      authorities: Some(files.0.join("a.pem")),
      verify: true,
      client: None,
      min_version: TlsVersion::V1_2,
      post_quantum,
      post_quantum_certificates: false,
      alpn: Vec::new(),
      start: None,
    }
  }

  /// A whole handshake in memory between both sides of the gateway.
  fn shake_hands(
    listener: &str,
    backend: &PoolTls,
    files: &Files,
  ) -> Result<[Handshakes; 2], Error> {
    let server_side = Tls::load(&config(files, listener), None).expect("a listener");
    let client_side = BackendTls::load(backend, None).expect("a backend");
    let name = client_side.name("ignored").expect("a name");
    let mut client = ClientConnection::new(Arc::clone(client_side.config(true)), name)?;
    let mut server = ServerConnection::new(Arc::clone(&only(&server_side).config))?;
    while client.is_handshaking() || server.is_handshaking() {
      let mut bytes = Vec::new();
      client.write_tls(&mut bytes).expect("in memory");
      server.read_tls(&mut bytes.as_slice()).expect("in memory");
      server.process_new_packets()?;
      let mut bytes = Vec::new();
      server.write_tls(&mut bytes).expect("in memory");
      client.read_tls(&mut bytes.as_slice()).expect("in memory");
      client.process_new_packets()?;
    }
    client_side.counts.add(&client);
    only(&server_side).counts.add(&server);
    Ok([
      client_side.counts.numbers(),
      only(&server_side).counts.numbers(),
    ])
  }

  #[test]
  fn both_sides_agree_on_keys_that_a_quantum_computer_cannot_find() {
    let files = Files::pair("quantum");
    let handshakes = |post_quantum| {
      [Handshakes {
        all: 1,
        post_quantum,
      }; 2]
    };
    let shake = |listener: &str, backend| shake_hands(listener, &tls(&files, backend), &files);
    let required = r#", min_version = "1.3", post_quantum = "required""#;
    assert_eq!(shake("", PostQuantum::Preferred), Ok(handshakes(1)));
    assert_eq!(shake(required, PostQuantum::Preferred), Ok(handshakes(1)));
    assert_eq!(shake("", PostQuantum::Off), Ok(handshakes(0)));
    let off = r#", post_quantum = "off""#;
    assert_eq!(shake(off, PostQuantum::Preferred), Ok(handshakes(0)));
    assert!(shake(required, PostQuantum::Off).is_err());
    assert!(shake(off, PostQuantum::Required).is_err());
  }

  #[test]
  fn believes_only_the_right_name_from_the_right_authority() {
    let files = Files::pair("belief");
    let good = tls(&files, PostQuantum::Preferred);
    assert!(shake_hands("", &good, &files).is_ok());
    let name = PoolTls {
      name: Some("c.com".to_owned()),
      ..good.clone()
    };
    assert!(shake_hands("", &name, &files).is_err());
    let authority = PoolTls {
      authorities: Some(files.0.join("b.pem")),
      ..good.clone()
    };
    assert!(shake_hands("", &authority, &files).is_err());
    let anybody = PoolTls {
      verify: false,
      ..name
    };
    assert!(shake_hands("", &anybody, &files).is_ok());
  }
}
