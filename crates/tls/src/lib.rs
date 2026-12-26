//! Certificates, and what the gateway wants from a TLS connection in either direction.

mod backend;
mod certificate;
mod counts;
mod listener;

pub use backend::BackendTls;
pub use certificate::{Certificate, CertificateStatus};
pub use counts::{Counts, Handshakes};
pub use listener::{Listener, Tls};

use std::path::Path;
use std::sync::Arc;

use limentin_config::{PostQuantum, TlsVersion};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::{NamedGroup, SupportedProtocolVersion, version};

static TLS12_AND_13: [&SupportedProtocolVersion; 2] = [&version::TLS13, &version::TLS12];
static ONLY_TLS13: [&SupportedProtocolVersion; 1] = [&version::TLS13];

fn versions(oldest: TlsVersion) -> &'static [&'static SupportedProtocolVersion] {
  match oldest {
    TlsVersion::V1_2 => &TLS12_AND_13,
    TlsVersion::V1_3 => &ONLY_TLS13,
  }
}

/// The hybrid key exchange comes first: a recording of the traffic stays secret as long as either
/// its classic half or its post-quantum half holds.
fn provider(post_quantum: PostQuantum) -> Arc<CryptoProvider> {
  let classic = [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
  let kx_groups = match post_quantum {
    PostQuantum::Required => vec![kx_group::X25519MLKEM768],
    PostQuantum::Preferred => [&[kx_group::X25519MLKEM768], classic.as_slice()].concat(),
    PostQuantum::Off => classic.to_vec(),
  };
  Arc::new(CryptoProvider {
    kx_groups,
    ..default_provider()
  })
}

/// Whether a connection agreed on its keys in a way that a quantum computer can't undo.
#[must_use]
pub fn is_post_quantum(group: NamedGroup) -> bool {
  group == NamedGroup::X25519MLKEM768
}

/// Reads a file, and says its name when that fails.
fn read(path: &Path) -> Result<Vec<u8>, String> {
  std::fs::read(path).map_err(|error| wrong(path, &error))
}

fn wrong(path: &Path, reason: &dyn std::fmt::Display) -> String {
  format!("{}: {reason}", path.display())
}
