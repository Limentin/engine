//! A private authority: a folder that signs certificates for systems that you control yourself.
//! With ML-DSA by default, which a quantum computer can't fake. No browser knows this authority.

use std::fmt::Display;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use limentin_base::{Name, write_secret};
use rcgen::{
  BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
  ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
  PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65, RevokedCertParams, SerialNumber,
};

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const AUTHORITY_DAYS: u32 = 3650;
const CERTIFICATE_DAYS: u32 = 365;
/// A list that is older is no longer believed, so it has to be written again before that.
const LIST_DAYS: u32 = 365;
/// Clocks differ.
const BEFORE: Duration = Duration::from_secs(60 * 60);

const CERTIFICATE: &str = "authority.pem";
const KEY: &str = "authority.key";
/// The list for gateways.
const REVOKED: &str = "revoked.pem";
/// One line per certificate: its serial number, its name and maybe the second it was revoked.
const SIGNED: &str = "signed.txt";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
  /// ML-DSA-65.
  PostQuantum,
  /// ECDSA with P-256, for programs that don't know ML-DSA yet.
  Classic,
}

/// Makes an authority in a folder.
///
/// # Errors
/// When there is one already, or the folder can't be written.
pub fn create(folder: &Path, kind: Kind) -> Result<(), String> {
  let file = folder.join(KEY);
  if file.exists() {
    return Err(format!("{}: there is an authority already", file.display()));
  }
  let mut params = CertificateParams::default();
  let (algorithm, name) = match kind {
    Kind::PostQuantum => (&PKCS_ML_DSA_65, "Private authority with ML-DSA"),
    Kind::Classic => (&PKCS_ECDSA_P256_SHA256, "Private authority with ECDSA"),
  };
  params.distinguished_name.push(DnType::CommonName, name);
  params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
  params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
  valid_for(&mut params, AUTHORITY_DAYS);
  let key = KeyPair::generate_for(algorithm).map_err(text)?;
  let certificate = params.self_signed(&key).map_err(text)?;
  write_secret(&folder.join(CERTIFICATE), &certificate.pem())?;
  write_secret(&folder.join(SIGNED), "")?;
  write_list(&Issuer::new(params, &key), &[], &folder.join(REVOKED))?;
  // Last, because it says that everything is there.
  write_secret(&file, &key.serialize_pem())
}

/// Writes `<name>.pem` and `<name>.key`, for a server or a client. An older pair is replaced.
///
/// # Errors
/// When a host can't be in a certificate, or the folder isn't an authority.
pub fn sign(folder: &Path, name: &str, hosts: &[&str]) -> Result<(), String> {
  let name = check(name)?;
  let authority = open(folder)?;
  let hosts: Vec<String> = hosts.iter().map(|&host| host.to_owned()).collect();
  let mut params = CertificateParams::new(hosts).map_err(text)?;
  params
    .distinguished_name
    .push(DnType::CommonName, name.to_string());
  let mut serial = [0; 16];
  getrandom::fill(&mut serial).map_err(text)?;
  // A serial number is positive and has no zero in front, and other programs show it that way.
  if let Some(first) = serial.first_mut() {
    *first = *first & 0x7f | 0x40;
  }
  params.serial_number = Some(SerialNumber::from_slice(&serial));
  params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
  params.extended_key_usages = vec![
    ExtendedKeyUsagePurpose::ServerAuth,
    ExtendedKeyUsagePurpose::ClientAuth,
  ];
  params.use_authority_key_identifier_extension = true;
  valid_for(&mut params, CERTIFICATE_DAYS);
  let key = KeyPair::generate_for(authority.key().algorithm()).map_err(text)?;
  let certificate = params.signed_by(&key, &authority).map_err(text)?;

  // Noted first: what isn't noted can't be revoked.
  let mut signed = read_signed(folder)?;
  signed.push(Signed {
    serial: serial.iter().map(|byte| format!("{byte:02x}")).collect(),
    name: name.to_string(),
    revoked: None,
  });
  write_signed(folder, &signed)?;
  write_secret(&folder.join(format!("{name}.key")), &key.serialize_pem())?;
  write_secret(&folder.join(format!("{name}.pem")), &certificate.pem())
}

/// Puts every certificate with this name on the list of those that no longer count.
///
/// # Errors
/// When there is none.
pub fn revoke(folder: &Path, name: &str) -> Result<(), String> {
  let authority = open(folder)?;
  let mut signed = read_signed(folder)?;
  let mut found = false;
  let now = seconds_since_1970(SystemTime::now());
  for one in signed.iter_mut().filter(|one| one.name == name) {
    found = true;
    one.revoked.get_or_insert(now);
  }
  if !found {
    return Err(format!("this authority signed nothing named {name:?}"));
  }
  write_signed(folder, &signed)?;
  write_list(&authority, &signed, &folder.join(REVOKED))
}

struct Signed {
  /// In hexadecimal.
  serial: String,
  name: String,
  revoked: Option<u64>,
}

fn check(name: &str) -> Result<Name, String> {
  if ["authority", "revoked", "signed"].contains(&name) {
    return Err(format!("{name} is the name of another file here"));
  }
  Name::try_from(name).map_err(text)
}

fn text(error: impl Display) -> String {
  error.to_string()
}

fn read(folder: &Path, file: &str) -> Result<String, String> {
  let file = folder.join(file);
  fs::read_to_string(&file).map_err(|error| format!("{}: {error}", file.display()))
}

fn open(folder: &Path) -> Result<Issuer<'static, KeyPair>, String> {
  let key = KeyPair::from_pem(&read(folder, KEY)?).map_err(text)?;
  Issuer::from_ca_cert_pem(&read(folder, CERTIFICATE)?, key).map_err(text)
}

fn read_signed(folder: &Path) -> Result<Vec<Signed>, String> {
  let line = |line: &str| {
    let mut words = line.split(' ').map(str::to_owned);
    let (serial, name) = (words.next()?, words.next()?);
    let revoked = match words.next() {
      Some(second) => Some(second.parse().ok()?),
      None => None,
    };
    Some(Signed {
      serial,
      name,
      revoked,
    })
  };
  read(folder, SIGNED)?
    .lines()
    .map(|text| line(text).ok_or_else(|| format!("{SIGNED}: what is {text:?}?")))
    .collect()
}

fn write_signed(folder: &Path, signed: &[Signed]) -> Result<(), String> {
  let line = |one: &Signed| match one.revoked {
    Some(second) => format!("{} {} {second}\n", one.serial, one.name),
    None => format!("{} {}\n", one.serial, one.name),
  };
  let text: String = signed.iter().map(line).collect();
  write_secret(&folder.join(SIGNED), &text)
}

fn write_list(
  authority: &Issuer<'_, impl rcgen::SigningKey>,
  signed: &[Signed],
  file: &Path,
) -> Result<(), String> {
  let mut revoked = Vec::new();
  for one in signed {
    let Some(second) = one.revoked else { continue };
    revoked.push(RevokedCertParams {
      serial_number: SerialNumber::from_slice(&bytes(&one.serial)?),
      revocation_time: (SystemTime::UNIX_EPOCH + Duration::from_secs(second)).into(),
      reason_code: None,
      invalidity_date: None,
    });
  }
  let now = SystemTime::now();
  let list = CertificateRevocationListParams {
    this_update: (now - BEFORE).into(),
    next_update: (now + DAY * LIST_DAYS).into(),
    crl_number: SerialNumber::from(seconds_since_1970(now)),
    issuing_distribution_point: None,
    revoked_certs: revoked,
    key_identifier_method: KeyIdMethod::Sha256,
  };
  let list = list.signed_by(authority).map_err(text)?;
  write_secret(file, &list.pem().map_err(text)?)
}

fn bytes(hexadecimal: &str) -> Result<Vec<u8>, String> {
  let digits: Vec<char> = hexadecimal.chars().collect();
  digits
    .chunks(2)
    .map(|pair| u8::from_str_radix(&pair.iter().collect::<String>(), 16))
    .collect::<Result<_, _>>()
    .map_err(|_| format!("{SIGNED}: {hexadecimal:?} is not a serial number"))
}

fn valid_for(params: &mut CertificateParams, days: u32) {
  let now = SystemTime::now();
  params.not_before = (now - BEFORE).into();
  params.not_after = (now + DAY * days).into();
}

fn seconds_since_1970(time: SystemTime) -> u64 {
  time
    .duration_since(SystemTime::UNIX_EPOCH)
    .unwrap_or_default()
    .as_secs()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn an_authority_is_made_once_and_notes_what_it_signs() {
    let folder = std::env::temp_dir().join(format!("limentin-authority-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    assert!(sign(&folder, "a", &["a.test"]).is_err(), "no authority yet");
    create(&folder, Kind::PostQuantum).expect("an authority");
    assert!(create(&folder, Kind::Classic).is_err(), "never replaced");
    sign(&folder, "a", &["a.test", "10.0.0.1"]).expect("a certificate");
    sign(&folder, "a", &["a.test"]).expect("a newer one");
    for (name, host) in [("../a", "a.test"), ("authority", "a.test"), ("b", "ä.test")] {
      assert!(sign(&folder, name, &[host]).is_err(), "{name} {host}");
    }
    assert!(revoke(&folder, "b").is_err(), "it never signed that");
    revoke(&folder, "a").expect("a list");
    sign(&folder, "a", &["a.test"]).expect("a third one");
    let signed = read_signed(&folder).expect("the notes");
    let revoked: Vec<bool> = signed.iter().map(|one| one.revoked.is_some()).collect();
    assert_eq!(revoked, [true, true, false]);
    let _ = fs::remove_dir_all(folder);
  }
}
