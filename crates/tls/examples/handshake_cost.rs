//! What a post-quantum certificate costs per connection: bytes sent and time spent, both sides
//! proving themselves or only the server. In memory, on one thread, without tickets.
//!
//! `cargo run --release -p limentin-tls --example handshake_cost`

use std::error::Error;
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rcgen::{
  BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256,
  PKCS_ML_DSA_44, PKCS_ML_DSA_65, PKCS_ML_DSA_87, SignatureAlgorithm,
};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{
  ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, client,
};

const ROUNDS: u32 = 2000;

type Pair = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

fn main() -> Result<(), Box<dyn Error>> {
  let mut out = std::io::stdout();
  writeln!(
    out,
    "| Certificate | Who proves | From client | From server | Client | Server |\n|---|---|---|---|---|---|"
  )?;
  let kinds: [(&str, &'static SignatureAlgorithm); 4] = [
    ("ECDSA P-256", &PKCS_ECDSA_P256_SHA256),
    ("ML-DSA-44", &PKCS_ML_DSA_44),
    ("ML-DSA-65", &PKCS_ML_DSA_65),
    ("ML-DSA-87", &PKCS_ML_DSA_87),
  ];
  for (name, kind) in kinds {
    for both in [false, true] {
      let (client, server) = configs(kind, both)?;
      let mut total = Cost::default();
      for _ in 0..ROUNDS {
        total.add(&client, &server)?;
      }
      writeln!(
        out,
        "| {name} | {} | {} bytes | {} bytes | {} µs | {} µs |",
        if both { "both" } else { "the server" },
        total.up / ROUNDS as usize,
        total.down / ROUNDS as usize,
        (total.client / ROUNDS).as_micros(),
        (total.server / ROUNDS).as_micros(),
      )?;
    }
  }
  Ok(())
}

fn configs(
  kind: &'static SignatureAlgorithm,
  both: bool,
) -> Result<(Arc<ClientConfig>, Arc<ServerConfig>), Box<dyn Error>> {
  let mut params = CertificateParams::default();
  params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let authority = CertifiedIssuer::self_signed(params, KeyPair::generate_for(kind)?)?;
  let pair = || -> Result<Pair, Box<dyn Error>> {
    let key = KeyPair::generate_for(kind)?;
    let params = CertificateParams::new(["shop.test".to_owned()])?;
    let certificate = params.signed_by(&key, &authority)?;
    let key = PrivateKeyDer::try_from(key.serialize_der())?;
    Ok((vec![certificate.der().clone()], key))
  };
  let mut roots = RootCertStore::empty();
  roots.add(authority.der().clone())?;
  let roots = Arc::new(roots);
  let provider = Arc::new(default_provider());

  let client = ClientConfig::builder_with_provider(Arc::clone(&provider))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(Arc::clone(&roots));
  let mut client = if both {
    let (chain, key) = pair()?;
    client.with_client_auth_cert(chain, key)?
  } else {
    client.with_no_client_auth()
  };
  client.resumption = client::Resumption::disabled();
  let server = ServerConfig::builder_with_provider(Arc::clone(&provider))
    .with_safe_default_protocol_versions()?;
  let server = if both {
    server.with_client_cert_verifier(
      WebPkiClientVerifier::builder_with_provider(roots, provider).build()?,
    )
  } else {
    server.with_no_client_auth()
  };
  let (chain, key) = pair()?;
  let mut server = server.with_single_cert(chain, key)?;
  server.send_tls13_tickets = 0;
  Ok((Arc::new(client), Arc::new(server)))
}

#[derive(Default)]
struct Cost {
  up: usize,
  down: usize,
  client: Duration,
  server: Duration,
}

impl Cost {
  fn add(
    &mut self,
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
  ) -> Result<(), Box<dyn Error>> {
    let start = Instant::now();
    let mut client = ClientConnection::new(Arc::clone(client), "shop.test".try_into()?)?;
    self.client += start.elapsed();
    let start = Instant::now();
    let mut server = ServerConnection::new(Arc::clone(server))?;
    self.server += start.elapsed();
    while client.is_handshaking() || server.is_handshaking() {
      let mut bytes = Vec::new();
      let start = Instant::now();
      while client.wants_write() {
        client.write_tls(&mut bytes)?;
      }
      self.client += start.elapsed();
      self.up += bytes.len();
      let start = Instant::now();
      let mut rest = bytes.as_slice();
      while !rest.is_empty() {
        server.read_tls(&mut rest)?;
        server.process_new_packets()?;
      }
      let mut bytes = Vec::new();
      while server.wants_write() {
        server.write_tls(&mut bytes)?;
      }
      self.server += start.elapsed();
      self.down += bytes.len();
      let start = Instant::now();
      let mut rest = bytes.as_slice();
      while !rest.is_empty() {
        client.read_tls(&mut rest)?;
        client.process_new_packets()?;
      }
      self.client += start.elapsed();
    }
    Ok(())
  }
}
