use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use limentin_config::{self as config, HostPattern};
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::x509::AlgorithmIdentifier;

use crate::{read, wrong};

/// The issuer of a certificate that nobody else vouches for, such as the one that we make until a
/// real one is there.
const ITSELF: &str = "itself";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// Most certificates are renewed a month before their end.
const WARN_BEFORE: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// A certificate with its key, ready to use.
#[derive(Debug)]
pub struct Certificate {
  name: String,
  /// Lowercase. `*.example.com` is kept as `.example.com`.
  hosts: Vec<String>,
  /// Instead of `hosts`, if the config says so.
  serve: Vec<Option<HostPattern>>,
  issuer: String,
  kind: KeyKind,
  post_quantum: bool,
  starts: SystemTime,
  ends: SystemTime,
  pub(crate) key: Arc<CertifiedKey>,
}

/// A certificate as people want to see it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateStatus {
  pub name: String,
  pub hosts: Vec<String>,
  pub issuer: String,
  /// Such as `ML-DSA-65` or `P-256`.
  pub key: String,
  /// Its key and the signature under it.
  pub post_quantum: bool,
  /// 0 once it has ended.
  pub days_left: u64,
  pub ends_soon: bool,
}

/// Whom a certificate belongs to.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Identity {
  /// Such as `CN=ann, O=Example`.
  pub subject: String,
  /// In hexadecimal, lowercase and without colons.
  pub serial: String,
  /// The common name in the subject, such as `ann`. `None` with more than one.
  pub name: Option<String>,
}

impl Identity {
  /// Of a certificate in DER.
  #[must_use]
  pub fn of(certificate: &[u8]) -> Option<Self> {
    let (_, parsed) = X509Certificate::from_der(certificate).ok()?;
    let mut names = parsed.subject().iter_common_name();
    let name = names.next().filter(|_| names.next().is_none());
    let name = name.and_then(|name| name.as_str().ok()).map(str::to_owned);
    Some(Self {
      name,
      subject: parsed.subject().to_string(),
      serial: format!("{:x}", parsed.tbs_certificate.serial),
    })
  }
}

impl Certificate {
  /// # Errors
  /// When a file is missing, the key belongs to another certificate, or it names no host and the
  /// config doesn't say for whom it is.
  pub fn load(config: &config::Certificate) -> Result<Self, String> {
    let chain = read_chain(&config.chain)?;
    let key = read_key(&config.key)?;
    let mut certified = CertifiedKey::new(
      chain,
      any_supported_type(&key).map_err(|error| wrong(&config.key, &error))?,
    );
    certified
      .keys_match()
      .map_err(|_| wrong(&config.key, &"the key of another certificate"))?;
    if let Some(path) = &config.ocsp {
      certified.ocsp = Some(read(path)?);
    }
    let first = certified
      .cert
      .first()
      .ok_or_else(|| wrong(&config.chain, &"no certificate"))?;
    let (_, parsed) =
      X509Certificate::from_der(first).map_err(|error| wrong(&config.chain, &error))?;
    let kind = KeyKind::of(&parsed.tbs_certificate.subject_pki.algorithm);
    let signed = KeyKind::of(&parsed.signature_algorithm);
    let hosts = hosts(&parsed);
    if hosts.is_empty() && config.serve.is_empty() {
      let text = "the certificate names no host, and serve doesn't say who gets it";
      return Err(wrong(&config.chain, &text));
    }
    let time = |seconds: i64| {
      SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).unwrap_or(0))
    };
    let validity = parsed.validity();
    let (starts, ends) = (
      time(validity.not_before.timestamp()),
      time(validity.not_after.timestamp()),
    );
    Ok(Self {
      name: config.name.to_string(),
      serve: config.serve.clone(),
      hosts,
      issuer: if parsed.issuer() == parsed.subject() {
        ITSELF.to_owned()
      } else {
        parsed.issuer().to_string()
      },
      kind,
      post_quantum: kind.is_ml_dsa() && signed.is_ml_dsa(),
      starts,
      ends,
      key: Arc::new(certified),
    })
  }

  /// Whether a client that asks for `host` (lowercase) accepts it.
  #[must_use]
  pub fn covers(&self, host: &str) -> bool {
    self.fits(host).is_some()
  }

  /// How closely it fits `host`: the higher the better.
  pub(crate) fn fits(&self, host: &str) -> Option<usize> {
    if self.serve.is_empty() {
      return self.names(host).then_some(usize::MAX);
    }
    let fits = |pattern: &Option<HostPattern>| match pattern {
      None => Some(0),
      Some(HostPattern::Exact(name)) => (name == host).then_some(usize::MAX),
      Some(HostPattern::Below(end)) => host.ends_with(end).then_some(end.len()),
    };
    self.serve.iter().filter_map(fits).max()
  }

  fn names(&self, host: &str) -> bool {
    // An address in a certificate is written without the brackets of a URL.
    let host = host.trim_start_matches('[').trim_end_matches(']');
    // A `*` stands for one label.
    let above = host.find('.').and_then(|dot| host.get(dot..));
    self
      .hosts
      .iter()
      .any(|name| name == host || (name.starts_with('.') && Some(name.as_str()) == above))
  }

  #[must_use]
  pub fn is_post_quantum(&self) -> bool {
    self.post_quantum
  }

  /// Whether the two are for the same hosts, or for some of them.
  pub(crate) fn has_hosts_of(&self, other: &Self) -> bool {
    if self.serve.is_empty() && other.serve.is_empty() {
      return self.hosts.iter().any(|host| other.hosts.contains(host));
    }
    self.serve == other.serve
  }

  /// Whether nobody needs to ask for a new one: it is real, names exactly these hosts and has more
  /// than a third of its time left.
  #[must_use]
  pub fn is_enough_for(&self, hosts: &[String], now: SystemTime) -> bool {
    let left = self.ends.duration_since(now).unwrap_or_default();
    let whole = self.ends.duration_since(self.starts).unwrap_or_default();
    let mut wanted: Vec<&str> = hosts
      .iter()
      .map(|host| host.strip_prefix('*').unwrap_or(host))
      .collect();
    let mut named: Vec<&str> = self.hosts.iter().map(String::as_str).collect();
    wanted.sort_unstable();
    named.sort_unstable();
    self.issuer != ITSELF && wanted == named && left > whole / 3
  }

  #[must_use]
  pub fn status(&self, now: SystemTime) -> CertificateStatus {
    let left = self.ends.duration_since(now).unwrap_or_default();
    let whole = self.ends.duration_since(self.starts).unwrap_or_default();
    CertificateStatus {
      name: self.name.clone(),
      hosts: self
        .hosts
        .iter()
        .map(|host| match host.strip_prefix('.') {
          Some(host) => format!("*.{host}"),
          None => host.clone(),
        })
        .collect(),
      issuer: self.issuer.clone(),
      key: self.kind.name().to_owned(),
      post_quantum: self.post_quantum,
      days_left: left.as_secs() / DAY.as_secs(),
      // Some certificates live for only a few days.
      ends_soon: left < WARN_BEFORE.min(whole / 5),
    }
  }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyKind {
  MlDsa44,
  MlDsa65,
  MlDsa87,
  P256,
  P384,
  P521,
  Ed25519,
  Rsa,
  Other,
}

impl KeyKind {
  /// For the algorithm of a key. Of the algorithm of a signature, it only knows ML-DSA for sure.
  fn of(algorithm: &AlgorithmIdentifier) -> Self {
    let curve = || algorithm.parameters.as_ref()?.as_oid().ok();
    match algorithm.algorithm.to_id_string().as_str() {
      "2.16.840.1.101.3.4.3.17" => Self::MlDsa44,
      "2.16.840.1.101.3.4.3.18" => Self::MlDsa65,
      "2.16.840.1.101.3.4.3.19" => Self::MlDsa87,
      "1.2.840.113549.1.1.1" => Self::Rsa,
      "1.3.101.112" => Self::Ed25519,
      "1.2.840.10045.2.1" => match curve().map(|curve| curve.to_id_string()).as_deref() {
        Some("1.2.840.10045.3.1.7") => Self::P256,
        Some("1.3.132.0.34") => Self::P384,
        Some("1.3.132.0.35") => Self::P521,
        _ => Self::Other,
      },
      _ => Self::Other,
    }
  }

  fn is_ml_dsa(self) -> bool {
    matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
  }

  fn name(self) -> &'static str {
    match self {
      Self::MlDsa44 => "ML-DSA-44",
      Self::MlDsa65 => "ML-DSA-65",
      Self::MlDsa87 => "ML-DSA-87",
      Self::P256 => "P-256",
      Self::P384 => "P-384",
      Self::P521 => "P-521",
      Self::Ed25519 => "Ed25519",
      Self::Rsa => "RSA",
      Self::Other => "other",
    }
  }
}

pub fn read_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
  let chain = CertificateDer::pem_slice_iter(&read(path)?)
    .collect::<Result<Vec<_>, _>>()
    .map_err(|error| wrong(path, &error))?;
  if chain.is_empty() {
    return Err(wrong(path, &"no certificate in PEM"));
  }
  Ok(chain)
}

pub fn read_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
  PrivateKeyDer::from_pem_slice(&read(path)?).map_err(|error| wrong(path, &error))
}

/// Whether one of the names is in a certificate in DER. A name with a star is the same name in the
/// certificate, or one that it stands for.
pub fn has_one_of(certificate: &[u8], names: &[String]) -> bool {
  let Ok((_, parsed)) = X509Certificate::from_der(certificate) else {
    return false;
  };
  let Ok(Some(inside)) = parsed.subject_alternative_name() else {
    return false;
  };
  let is_one = |host: &str, wanted: &str| {
    let (host, wanted) = (host.to_ascii_lowercase(), wanted.to_ascii_lowercase());
    let covers = |pattern: &str, name: &str| {
      let rest = name.split_once('.').map(|(_, rest)| rest);
      pattern
        .strip_prefix("*.")
        .is_some_and(|below| rest == Some(below))
    };
    host == wanted || covers(&host, &wanted) || covers(&wanted, &host)
  };
  inside.value.general_names.iter().any(|name| match name {
    GeneralName::DNSName(host) => names.iter().any(|wanted| is_one(host, wanted)),
    GeneralName::URI(address) => names.iter().any(|wanted| wanted == address),
    _ => false,
  })
}

fn hosts(certificate: &X509Certificate) -> Vec<String> {
  let Ok(Some(names)) = certificate.subject_alternative_name() else {
    return Vec::new();
  };
  names
    .value
    .general_names
    .iter()
    .filter_map(|name| match name {
      GeneralName::DNSName(name) => {
        let name = name.to_ascii_lowercase();
        Some(name.strip_prefix('*').map(str::to_owned).unwrap_or(name))
      }
      GeneralName::IPAddress(bytes) => <[u8; 4]>::try_from(*bytes)
        .map(std::net::IpAddr::from)
        .or_else(|_| <[u8; 16]>::try_from(*bytes).map(std::net::IpAddr::from))
        .ok()
        .map(|address| address.to_string()),
      _ => None,
    })
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::listener::testing::Files;

  #[test]
  fn covers_its_names_and_one_label_under_a_star() {
    let files = Files::new("covers");
    let config = files.certificate("a", &["Example.com", "*.example.com", "10.0.0.1"]);
    let certificate = Certificate::load(&config).expect("a certificate");
    for host in ["example.com", "a.example.com", "10.0.0.1"] {
      assert!(certificate.covers(host), "{host}");
    }
    for host in [
      "a.b.example.com",
      "xexample.com",
      ".example.com.",
      "com",
      "",
    ] {
      assert!(!certificate.covers(host), "{host}");
    }
  }

  #[test]
  fn refuses_the_key_of_another_certificate() {
    let files = Files::new("mixed");
    let mut config = files.certificate("a", &["a"]);
    config.key = files.certificate("b", &["b"]).key;
    let error = Certificate::load(&config).expect_err("wrong key");
    assert!(error.contains("another certificate"), "{error}");
  }

  #[test]
  fn warns_before_the_end() {
    let files = Files::new("ends");
    let certificate = Certificate::load(&files.certificate("a", &["a"])).expect("a certificate");
    let status = |days: u32| certificate.status(certificate.ends - DAY * days);
    assert!(!status(20).ends_soon);
    assert!(status(13).ends_soon);
    assert_eq!(status(13).days_left, 13);
    assert_eq!(certificate.status(certificate.ends + DAY).days_left, 0);
  }
}
