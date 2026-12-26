//! Certificates that the gateway gets by itself, from an authority with the ACME protocol such as
//! Let's Encrypt. The result is files: whoever uses them doesn't need to know where they came from.

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use instant_acme::{
  Account, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus,
  RetryPolicy,
};
use limentin_config::{Acme, Certificate, Config};
use rcgen::generate_simple_self_signed;
use tokio::process::Command;
use tokio::time::{sleep, timeout};

const FOLDER_OF_CHALLENGES: &str = "/.well-known/acme-challenge/";
/// For a script that changes a DNS record.
const DNS_TIME: Duration = Duration::from_secs(120);
/// For the authority to look and decide.
const PATIENCE: Duration = Duration::from_secs(120);

/// What the authority may ask for over HTTP right now, by its token.
#[derive(Clone, Default)]
pub struct Challenges(Arc<RwLock<HashMap<String, String>>>);

impl Challenges {
  /// The answer, if this path is a question of the authority that we expect.
  #[must_use]
  pub fn answer(&self, path: &str) -> Option<String> {
    let token = path.strip_prefix(FOLDER_OF_CHALLENGES)?;
    let known = self.0.read().unwrap_or_else(PoisonError::into_inner);
    known.get(token).cloned()
  }

  fn change(&self, change: impl FnOnce(&mut HashMap<String, String>)) {
    change(&mut self.0.write().unwrap_or_else(PoisonError::into_inner));
  }
}

/// Something that proves that a host is ours, for as long as the authority looks.
enum Proof {
  Http(String),
  Dns { name: String, value: String },
}

/// Writes a certificate that nobody trusts wherever an automatic one isn't there yet.
///
/// # Errors
/// When the folder can't be used.
pub fn fill_in(config: &Config) -> Result<(), String> {
  for certificate in &config.certificates {
    if certificate.automatic.is_empty() || certificate.chain.exists() {
      continue;
    }
    let own = generate_simple_self_signed(certificate.automatic.clone())
      .map_err(|error| format!("certificate {}: {error}", certificate.name))?;
    write_pair(
      certificate,
      &own.cert.pem(),
      &own.signing_key.serialize_pem(),
    )?;
  }
  Ok(())
}

/// Whether it is time to ask for this certificate. Reads its files.
#[must_use]
pub fn needs_renewal(certificate: &Certificate) -> bool {
  !certificate.automatic.is_empty()
    && !limentin_tls::Certificate::load(certificate)
      .is_ok_and(|there| there.is_enough_for(&certificate.automatic, SystemTime::now()))
}

/// Gets a certificate and writes its files.
///
/// # Errors
/// Says what the authority didn't like, or what went wrong on the way.
pub async fn obtain(
  acme: &Acme,
  certificate: &Certificate,
  challenges: &Challenges,
) -> Result<(), String> {
  let mut proofs = Vec::new();
  let result = order(acme, certificate, challenges, &mut proofs).await;
  for proof in proofs {
    match proof {
      Proof::Http(token) => challenges.change(|all| drop(all.remove(&token))),
      Proof::Dns { name, value } => {
        // A record that stays does no harm.
        let _ = change_dns(acme, "remove", &name, &value).await;
      }
    }
  }
  let (chain, key) = result?;
  write_pair(certificate, &chain, &key)
}

async fn order(
  acme: &Acme,
  certificate: &Certificate,
  challenges: &Challenges,
  proofs: &mut Vec<Proof>,
) -> Result<(String, String), String> {
  let account = account(acme).await?;
  let hosts: Vec<Identifier> = certificate
    .automatic
    .iter()
    .map(|host| Identifier::Dns(host.clone()))
    .collect();
  let mut order = account
    .new_order(&NewOrder::new(&hosts))
    .await
    .map_err(text)?;

  let mut waits_for_dns = false;
  let mut authorizations = order.authorizations();
  while let Some(authorization) = authorizations.next().await {
    let mut authorization = authorization.map_err(text)?;
    if authorization.status != AuthorizationStatus::Pending {
      continue;
    }
    let kind = if acme.dns_command.is_some() {
      ChallengeType::Dns01
    } else {
      ChallengeType::Http01
    };
    let challenge = authorization
      .challenge(kind)
      .ok_or("the authority offers no way to prove that the host is ours")?;
    if acme.dns_command.is_some() {
      let host = challenge.identifier().to_string();
      let name = format!("_acme-challenge.{}", host.trim_start_matches("*."));
      let value = challenge.key_authorization().dns_value();
      change_dns(acme, "add", &name, &value).await?;
      proofs.push(Proof::Dns { name, value });
      waits_for_dns = true;
    } else {
      let token = challenge.token.clone();
      let answer = challenge.key_authorization().as_str().to_owned();
      challenges.change(|all| drop(all.insert(token.clone(), answer)));
      proofs.push(Proof::Http(token));
    }
  }
  if waits_for_dns {
    sleep(acme.dns_wait).await;
  }
  // Only now, or the authority would look before all records are there.
  let mut authorizations = order.authorizations();
  while let Some(authorization) = authorizations.next().await {
    let mut authorization = authorization.map_err(text)?;
    if authorization.status != AuthorizationStatus::Pending {
      continue;
    }
    let kind = if waits_for_dns {
      ChallengeType::Dns01
    } else {
      ChallengeType::Http01
    };
    if let Some(mut challenge) = authorization.challenge(kind) {
      challenge.set_ready().await.map_err(text)?;
    }
  }

  let patience = RetryPolicy::new().timeout(PATIENCE);
  if order.poll_ready(&patience).await.map_err(text)? != OrderStatus::Ready {
    return Err(refusal(&mut order).await);
  }
  let key = order.finalize().await.map_err(text)?;
  let chain = order.poll_certificate(&patience).await.map_err(text)?;
  Ok((chain, key))
}

/// What the authority found when it looked.
async fn refusal(order: &mut instant_acme::Order) -> String {
  let mut reasons = Vec::new();
  let mut authorizations = order.authorizations();
  while let Some(Ok(authorization)) = authorizations.next().await {
    for challenge in &authorization.challenges {
      if let Some(error) = &challenge.error {
        reasons.push(error.to_string());
      }
    }
  }
  if reasons.is_empty() {
    "the authority refused".to_owned()
  } else {
    format!("the authority refused: {}", reasons.join("; "))
  }
}

/// With every reason behind the error, or a refused connection would only say "client error".
fn text(error: instant_acme::Error) -> String {
  let mut words = error.to_string();
  let mut reason = error.source();
  while let Some(error) = reason {
    let more = error.to_string();
    if !words.contains(&more) {
      words = format!("{words}: {more}");
    }
    reason = error.source();
  }
  words
}

/// Our account at the authority. It is made once and kept in a file.
async fn account(acme: &Acme) -> Result<Account, String> {
  let builder = || match &acme.authorities {
    Some(path) => Account::builder_with_root(path).map_err(text),
    None => Account::builder().map_err(text),
  };
  // Another authority, another account.
  let place: String = acme
    .directory
    .chars()
    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
    .collect();
  let file = acme.folder.join(format!("account-{place}.json"));
  if let Ok(known) = fs::read_to_string(&file) {
    let known =
      serde_json::from_str(&known).map_err(|error| format!("{}: {error}", file.display()))?;
    return builder()?.from_credentials(known).await.map_err(text);
  }
  let contact: Vec<&str> = acme.contact.iter().map(String::as_str).collect();
  let new = NewAccount {
    contact: &contact,
    terms_of_service_agreed: true,
    only_return_existing: false,
  };
  let (account, credentials) = builder()?
    .create(&new, acme.directory.clone(), None)
    .await
    .map_err(text)?;
  let credentials = serde_json::to_string(&credentials).map_err(|error| error.to_string())?;
  write_secret(&file, &credentials)?;
  Ok(account)
}

async fn change_dns(acme: &Acme, change: &str, name: &str, value: &str) -> Result<(), String> {
  let Some(command) = &acme.dns_command else {
    return Ok(());
  };
  let wrong = |reason: String| format!("{} {change} {name}: {reason}", command.display());
  let run = Command::new(command)
    .args([change, name, value])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .kill_on_drop(true)
    .status();
  match timeout(DNS_TIME, run).await {
    Ok(Ok(status)) if status.success() => Ok(()),
    Ok(Ok(status)) => Err(wrong(status.to_string())),
    Ok(Err(error)) => Err(wrong(error.to_string())),
    Err(_) => Err(wrong("it takes too long".to_owned())),
  }
}

fn write_pair(certificate: &Certificate, chain: &str, key: &str) -> Result<(), String> {
  write_secret(&certificate.chain, &format!("{key}{chain}"))
}

/// Only for our own user, and never half of it.
fn write_secret(file: &Path, text: &str) -> Result<(), String> {
  let write = || -> io::Result<()> {
    if let Some(folder) = file.parent() {
      fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)?;
    }
    let mut name = file.file_name().unwrap_or_default().to_owned();
    name.push(".new");
    let new = file.with_file_name(name);
    // One that was left behind could be open for others.
    let _ = fs::remove_file(&new);
    let mut out = fs::OpenOptions::new()
      .write(true)
      .create_new(true)
      .mode(0o600)
      .open(&new)?;
    out.write_all(text.as_bytes())?;
    out.sync_all()?;
    fs::rename(&new, file)
  };
  write().map_err(|error| format!("{}: {error}", file.display()))
}

#[cfg(test)]
mod tests {
  use std::os::unix::fs::PermissionsExt;

  use super::*;

  #[test]
  fn answers_only_questions_that_it_expects() {
    let challenges = Challenges::default();
    challenges.change(|all| drop(all.insert("abc".to_owned(), "abc.key".to_owned())));
    let answer = |path: &str| challenges.answer(path);
    assert_eq!(
      answer("/.well-known/acme-challenge/abc").as_deref(),
      Some("abc.key")
    );
    for path in [
      "/.well-known/acme-challenge/x",
      "/.well-known/acme-challenge/",
      "/abc",
    ] {
      assert_eq!(answer(path), None, "{path}");
    }
  }

  #[test]
  fn a_stand_in_opens_the_address_but_a_real_one_is_still_needed() {
    let folder = std::env::temp_dir().join(format!("limentin-acme-{}", std::process::id()));
    let text = format!(
      r#"
      [acme]
      folder = "{}"
      terms_agreed = true
      [[certificates]]
      name = "a"
      hosts = ["a.com"]
      [[listeners]]
      address = "127.0.0.1:443"
      tls = {{ certificates = ["a"] }}
      [[virtual_servers]]
      name = "v"
      listen = "127.0.0.1:443"
      routes = [{{ path = "/", pool = "p" }}]
      [[pools]]
      name = "p"
      servers = ["127.0.0.1:1"]
      "#,
      folder.display()
    );
    let config = Config::parse(&text).expect("a config");
    fill_in(&config).expect("a folder");
    let certificate = config.certificates.first().expect("one");
    let mode = fs::metadata(&certificate.key)
      .expect("a key")
      .permissions()
      .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(limentin_tls::Tls::load(&config, None).is_ok());
    assert!(needs_renewal(certificate));
    let before = fs::read(&certificate.key).expect("a key");
    fill_in(&config).expect("a folder");
    assert_eq!(fs::read(&certificate.key).expect("a key"), before);
    let _ = fs::remove_dir_all(folder);
  }
}
