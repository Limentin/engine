use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use limentin_config::{TokenKeys, Tokens};
use serde_json::Value;

use crate::jwt::{Demands, Refusal, Unchecked, is_kind, name_in};
use crate::keys::Key;
use crate::proof::{Seen, Shown, check_holder};
use crate::provider::{NotGood, Provider, find, read_key_file, read_secret};
use crate::web::AnyWeb;

/// Checks the tokens of one issuer.
pub struct TokenCheck {
  pub config: Tokens,
  keys: Keys,
  seen: Arc<Seen>,
}

enum Keys {
  Own(Vec<Key>),
  Theirs(Box<Provider>),
}

/// What is in a good token.
#[derive(Debug, Eq, PartialEq)]
pub struct Good {
  pub claims: Value,
  pub user: Option<String>,
}

impl TokenCheck {
  pub(crate) fn seen(&self) -> &Seen {
    &self.seen
  }

  /// # Errors
  /// When a file of keys can't be used.
  pub fn new(config: Tokens, web: AnyWeb, before: Option<&Self>) -> Result<Self, String> {
    let theirs = |place| {
      let issuer = config.issuer.address.clone();
      Keys::Theirs(Box::new(Provider::new(issuer, web, place)))
    };
    let keys = match &config.keys {
      TokenKeys::Issuer => theirs(None),
      TokenKeys::Address(place) => theirs(Some(place.clone())),
      TokenKeys::File(file) => Keys::Own(read_key_file(file)?),
      TokenKeys::Secret(file) => {
        let key = Key::from_secret(read_secret(file)?.as_bytes());
        Keys::Own(vec![
          key.map_err(|error| format!("{}: {error}", file.display()))?,
        ])
      }
    };
    Ok(Self {
      config,
      keys,
      // Or somebody could show a proof a second time.
      seen: before.map_or_else(Arc::default, |before| Arc::clone(&before.seen)),
    })
  }

  /// The file that it depends on.
  #[must_use]
  pub fn file(config: &Tokens) -> Option<&PathBuf> {
    match &config.keys {
      TokenKeys::File(file) | TokenKeys::Secret(file) => Some(file),
      _ => None,
    }
  }

  /// # Errors
  /// When the token isn't good, or nobody can say it now.
  pub async fn check(&self, token: &str, shown: &Shown<'_>) -> Result<Good, NotGood> {
    let unchecked = Unchecked::read(token)?;
    let algorithm = unchecked.algorithm_of(&self.config.algorithms)?;
    if let Some(kind) = &self.config.kind
      && !is_kind(&unchecked.head, kind)
    {
      return Err(Refusal::Kind.into());
    }
    let claims = match &self.keys {
      Keys::Theirs(provider) => provider.verify(unchecked, algorithm).await?,
      Keys::Own(keys) => {
        let id = unchecked.key_id().map(str::to_owned);
        unchecked.verify(algorithm, find(keys, id.as_deref(), algorithm))?
      }
    };
    let now = SystemTime::now();
    let demands = Demands {
      issuer: &self.config.issuer.address,
      audience: &self.config.audience,
      leeway: self.config.leeway,
      now,
    };
    demands.check(&claims)?;
    check_holder(token, &claims, shown, &self.seen, now)?;
    let user = name_in(&claims, &self.config.user);
    Ok(Good { claims, user })
  }
}
