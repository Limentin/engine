//! What the gateway shows to a backend, so that no backend secret is in a config or a log.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use http::{HeaderValue, Uri};
use limentin_config::{CredentialKind, Credentials as Config};
use serde_json::Value;

use crate::held::Held;
use crate::provider::read_secret;
use crate::web::{AnyWeb, ClientName, ask_for_token};

/// A new token comes so long before the old one ends.
const EARLY: Duration = Duration::from_secs(30);
/// For a server that doesn't say how long its token is good.
const USUAL: Duration = Duration::from_secs(300);

pub struct Credentials {
  pub config: Config,
  value: Kind,
}

enum Kind {
  Fixed(HeaderValue),
  Token(Box<Client>, Arc<Held<HeaderValue>>),
}

struct Client {
  web: AnyWeb,
  address: Uri,
  id: String,
  secret: String,
  form: Vec<(String, String)>,
}

fn secret_value(before: &str, value: &str) -> Result<HeaderValue, String> {
  let value = HeaderValue::from_str(&format!("{before}{value}"));
  let mut value = value.map_err(|_| "it can't be in a header".to_owned())?;
  value.set_sensitive(true);
  Ok(value)
}

impl Credentials {
  /// # Errors
  /// When a file can't be used.
  pub fn load(config: Config, web: AnyWeb) -> Result<Self, String> {
    let fixed = |file: &PathBuf, before: &str, value: &str| {
      let value = secret_value(before, value);
      let value = value.map_err(|error| format!("{}: {error}", file.display()))?;
      Ok::<_, String>(Kind::Fixed(value))
    };
    let value = match &config.kind {
      CredentialKind::File(file) => fixed(file, &config.before, &read_secret(file)?)?,
      CredentialKind::Password { user, file } => {
        let both = format!("{user}:{}", read_secret(file)?);
        fixed(file, "Basic ", &BASE64_STANDARD.encode(both))?
      }
      CredentialKind::Token {
        address,
        client_id,
        client_secret_file,
        scopes,
        ask,
        ..
      } => {
        let mut form = vec![("grant_type".to_owned(), "client_credentials".to_owned())];
        if !scopes.is_empty() {
          form.push(("scope".to_owned(), scopes.join(" ")));
        }
        form.extend(
          ask
            .iter()
            .map(|(name, value)| (name.clone(), value.clone())),
        );
        let client = Client {
          web,
          address: address.clone(),
          id: client_id.clone(),
          secret: read_secret(client_secret_file)?,
          form,
        };
        Kind::Token(Box::new(client), Arc::new(Held::new(EARLY)))
      }
    };
    Ok(Self { config, value })
  }

  /// The file that it depends on.
  #[must_use]
  pub fn file(config: &Config) -> &PathBuf {
    match &config.kind {
      CredentialKind::File(file)
      | CredentialKind::Password { file, .. }
      | CredentialKind::Token {
        client_secret_file: file,
        ..
      } => file,
    }
  }

  /// The value of the header.
  ///
  /// # Errors
  /// When there is no token. The text is for the log.
  pub async fn value(&self) -> Result<HeaderValue, String> {
    match &self.value {
      Kind::Fixed(value) => Ok(value.clone()),
      Kind::Token(client, held) => {
        let (web, address) = (Arc::clone(&client.web), client.address.clone());
        let (id, secret, form) = (
          client.id.clone(),
          client.secret.clone(),
          client.form.clone(),
        );
        let before = self.config.before.clone();
        let fetch = async move {
          let form: Vec<(&str, &str)> = form
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
          let client = ClientName {
            id: &id,
            secret: Some(&secret),
            in_form: false,
          };
          let said = ask_for_token(&web, &address, client, &form).await?;
          let said = said.map_err(|error| format!("{address}: {error}"))?;
          let token = said.get("access_token").and_then(Value::as_str);
          let token = token.ok_or_else(|| format!("{address}: it gave no token"))?;
          let good = said.get("expires_in").and_then(Value::as_u64);
          let good = good.map_or(USUAL, Duration::from_secs);
          let value = secret_value(&before, token)?;
          Ok((value, good.saturating_sub(EARLY)))
        };
        held.get(fetch).await
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;

  use http::header;
  use serde_json::json;

  use super::*;
  use crate::provider::tests::Pretend;

  fn secret_file(name: &str) -> PathBuf {
    let file = std::env::temp_dir().join(format!("limentin-{}-{name}", std::process::id()));
    std::fs::write(&file, "s3cret\n").expect("a file");
    file
  }

  fn load(file: &str, kind: impl Fn(PathBuf) -> CredentialKind, web: &Arc<Pretend>) -> Credentials {
    let file = secret_file(file);
    let config = Config {
      name: "c".try_into().expect("a name"),
      header: header::AUTHORIZATION,
      before: "Bearer ".to_owned(),
      kind: kind(file.clone()),
    };
    let web: AnyWeb = Arc::<Pretend>::clone(web);
    let credentials = Credentials::load(config, web).expect("credentials");
    let _ = std::fs::remove_file(file);
    credentials
  }

  #[tokio::test]
  async fn a_secret_comes_from_its_file_and_stays_out_of_logs() {
    let web = Arc::default();
    let value = load("fixed", CredentialKind::File, &web).value().await;
    let value = value.expect("a value");
    assert_eq!(value, "Bearer s3cret");
    assert_eq!(format!("{value:?}"), "Sensitive");
    let password = |file| CredentialKind::Password {
      user: "kim".to_owned(),
      file,
    };
    let value = load("password", password, &web).value().await;
    assert_eq!(value.expect("a value"), "Basic a2ltOnMzY3JldA==");
  }

  #[tokio::test]
  async fn a_token_is_fetched_once_and_used_until_it_ends() {
    let web: Arc<Pretend> = Arc::default();
    let address = "https://id.test/token";
    web.set(address, |request| {
      assert_eq!(request.headers()["authorization"], "Basic Z3c6czNjcmV0");
      (200, json!({"access_token": "abc", "expires_in": 3600}))
    });
    let token = |file| CredentialKind::Token {
      address: address.parse().expect("an address"),
      client_id: "gw".to_owned(),
      client_secret_file: file,
      scopes: vec!["a".to_owned(), "b".to_owned()],
      ask: BTreeMap::from([("audience".to_owned(), "shop".to_owned())]),
      authorities: None,
    };
    let credentials = load("token", token, &web);
    for _ in 0..3 {
      let value = credentials.value().await.expect("a value");
      assert_eq!(value, "Bearer abc");
    }
    let asked = web.asked.lock().expect("a lock").clone();
    let form = "grant_type=client_credentials&scope=a%20b&audience=shop";
    assert_eq!(asked, [(address.to_owned(), form.to_owned())]);
  }
}
