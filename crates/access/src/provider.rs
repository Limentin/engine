//! What an identity provider says about itself, and its keys.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http::Uri;
use limentin_config::Algorithm;
use serde_json::Value;

use crate::held::Held;
use crate::jwt::{Refusal, Unchecked};
use crate::keys::{Key, read_keys};
use crate::web::{AnyWeb, read_json};

const AN_HOUR: Duration = Duration::from_secs(3600);
/// How long old keys are used while the provider is down. After that nobody gets in, because
/// nobody could take back a stolen key.
const A_DAY: Duration = Duration::from_secs(24 * 3600);

/// Why a token could not be believed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NotGood {
  Refused(Refusal),
  /// The gateway can't find out. The text is for its log.
  Unable(String),
}

impl From<Refusal> for NotGood {
  fn from(refusal: Refusal) -> Self {
    Self::Refused(refusal)
  }
}

/// Where the parts of a provider are.
#[derive(Clone, Debug, Default)]
pub struct Places {
  pub sign_in: Option<Uri>,
  pub token: Option<Uri>,
  pub user_info: Option<Uri>,
  pub sign_out: Option<Uri>,
  keys: Option<Uri>,
  /// It can't read the secret of a client in a header.
  pub secret_in_form: bool,
  /// Its answers through the browser say whom they are from.
  pub names_itself: bool,
}

impl Places {
  fn read(said: &Value, issuer: &str) -> Result<Self, String> {
    if said.get("issuer").and_then(Value::as_str) != Some(issuer) {
      return Err(format!("{issuer}: it says that it is somebody else"));
    }
    let is_plain = issuer.starts_with("http://");
    let place = |name: &str| -> Option<Uri> {
      let uri: Uri = said.get(name)?.as_str()?.parse().ok()?;
      let is_safe = uri.scheme_str() == Some("https") || is_plain;
      (is_safe && uri.host().is_some()).then_some(uri)
    };
    let ways = said.get("token_endpoint_auth_methods_supported");
    let ways = ways.and_then(Value::as_array);
    let has = |name: &str| ways.is_some_and(|ways| ways.iter().any(|way| way == name));
    Ok(Self {
      sign_in: place("authorization_endpoint"),
      token: place("token_endpoint"),
      user_info: place("userinfo_endpoint"),
      sign_out: place("end_session_endpoint"),
      keys: place("jwks_uri"),
      secret_in_form: has("client_secret_post") && !has("client_secret_basic"),
      names_itself: said.get("authorization_response_iss_parameter_supported")
        == Some(&Value::Bool(true)),
    })
  }
}

pub struct Provider {
  pub issuer: String,
  pub web: AnyWeb,
  /// Where the keys are, if the config says it.
  keys_at: Option<Uri>,
  places: Arc<Held<Arc<Places>>>,
  keys: Arc<Held<Arc<Vec<Key>>>>,
}

impl Provider {
  pub fn new(issuer: String, web: AnyWeb, keys_at: Option<Uri>) -> Self {
    Self {
      issuer,
      web,
      keys_at,
      places: Arc::new(Held::new(A_DAY)),
      keys: Arc::new(Held::new(A_DAY)),
    }
  }

  pub async fn places(&self) -> Result<Arc<Places>, String> {
    let (web, issuer) = (Arc::clone(&self.web), self.issuer.clone());
    let fetch = async move {
      let start = issuer.trim_end_matches('/');
      let address = format!("{start}/.well-known/openid-configuration");
      let address: Uri = address.parse().map_err(|_| "no address".to_owned())?;
      let said = match read_json(&web, &address, None).await {
        Ok(said) => said,
        // A server that only knows OAuth has another place for it (RFC 8414).
        Err(error) => match for_oauth(&issuer) {
          Some(address) => read_json(&web, &address, None).await.map_err(|_| error)?,
          None => return Err(error),
        },
      };
      Ok((Arc::new(Places::read(&said, &issuer)?), AN_HOUR))
    };
    self.places.get(fetch).await
  }

  async fn fetch_keys(&self) -> Result<impl Future<Output = Fetched> + Send + 'static, String> {
    let place = match &self.keys_at {
      Some(place) => place.clone(),
      None => {
        let places = self.places().await?;
        let place = places.keys.clone();
        place.ok_or_else(|| format!("{}: it doesn't say where its keys are", self.issuer))?
      }
    };
    let web = Arc::clone(&self.web);
    Ok(async move {
      let said = read_json(&web, &place, None).await?;
      let keys = read_keys(said.to_string().as_bytes());
      let keys = keys.map_err(|error| format!("{place}: {error}"))?;
      Ok((Arc::new(keys), AN_HOUR))
    })
  }

  /// The values in a token, if this provider signed it. A key that we don't know may be new.
  pub async fn verify(&self, token: Unchecked<'_>, algorithm: Algorithm) -> Result<Value, NotGood> {
    let keys = async { self.keys.get(self.fetch_keys().await?).await };
    let mut keys = keys.await.map_err(NotGood::Unable)?;
    let id = token.key_id().map(str::to_owned);
    if find(&keys, id.as_deref(), algorithm).next().is_none() && self.keys.may_ask() {
      let newer = async { self.keys.renew(self.fetch_keys().await?, true).await };
      if let Ok(newer) = newer.await {
        keys = newer;
      }
    }
    let found = find(&keys, id.as_deref(), algorithm);
    Ok(token.verify(algorithm, found)?)
  }
}

type Fetched = Result<(Arc<Vec<Key>>, Duration), String>;

/// The keys that a token may mean.
pub fn find<'a>(
  keys: &'a [Key],
  id: Option<&'a str>,
  algorithm: Algorithm,
) -> impl Iterator<Item = &'a Key> {
  let fits = keys.iter().filter(move |key| key.fits(algorithm));
  let is_meant = move |key: &&Key| match (id, &key.id) {
    (Some(id), Some(own)) => id == own,
    // One of the two doesn't care about names.
    _ => true,
  };
  fits.filter(is_meant).take(8)
}

fn for_oauth(issuer: &str) -> Option<Uri> {
  let uri: Uri = issuer.parse().ok()?;
  let (scheme, host) = (uri.scheme_str()?, uri.authority()?);
  let path = uri.path().trim_end_matches('/');
  let address = format!("{scheme}://{host}/.well-known/oauth-authorization-server{path}");
  address.parse().ok()
}

/// # Errors
/// Names the file.
pub fn read_key_file(file: &Path) -> Result<Vec<Key>, String> {
  let wrong = |error: String| format!("{}: {error}", file.display());
  let text = std::fs::read(file).map_err(|error| wrong(error.to_string()))?;
  read_keys(&text).map_err(wrong)
}

/// A secret, without the end of its line.
///
/// # Errors
/// Names the file.
pub fn read_secret(file: &Path) -> Result<String, String> {
  let wrong = |error: String| format!("{}: {error}", file.display());
  let text = std::fs::read_to_string(file).map_err(|error| wrong(error.to_string()))?;
  match text.trim() {
    "" => Err(wrong("there is no secret in it".to_owned())),
    text => Ok(text.to_owned()),
  }
}

#[cfg(test)]
pub mod tests {
  use std::collections::HashMap;
  use std::sync::Mutex;

  use bytes::Bytes;
  use http::{Request, Response};
  use serde_json::json;

  use super::*;
  use crate::jwt::tests::Signer;
  use crate::web::{Asking, Web};

  type Answer = Box<dyn Fn(&Request<Bytes>) -> (u16, Value) + Send>;

  /// Other computers, which only this test knows.
  #[derive(Default)]
  pub struct Pretend {
    pub answers: Mutex<HashMap<String, Answer>>,
    pub asked: Mutex<Vec<(String, String)>>,
  }

  impl Pretend {
    pub fn set(
      &self,
      address: &str,
      answer: impl Fn(&Request<Bytes>) -> (u16, Value) + Send + 'static,
    ) {
      let mut answers = self.answers.lock().expect("a lock");
      answers.insert(address.to_owned(), Box::new(answer));
    }

    pub fn count(&self, address: &str) -> usize {
      let asked = self.asked.lock().expect("a lock");
      asked.iter().filter(|(one, _)| one == address).count()
    }
  }

  impl Web for Pretend {
    fn ask(&self, request: Request<Bytes>) -> Asking {
      let address = request.uri().to_string();
      let body = String::from_utf8_lossy(request.body()).into_owned();
      let mut asked = self.asked.lock().expect("a lock");
      asked.push((address.clone(), body));
      let answers = self.answers.lock().expect("a lock");
      let answer = answers.get(&address).map(|answer| answer(&request));
      Box::pin(async move {
        let (status, value) = answer.ok_or(format!("{address}: nobody there"))?;
        let response = Response::builder().status(status);
        response
          .body(Bytes::from(value.to_string()))
          .map_err(|error| error.to_string())
      })
    }
  }

  pub const ISSUER: &str = "https://id.test/realm";

  pub fn describe(web: &Pretend, more: Value) {
    let mut said = json!({
      "issuer": ISSUER,
      "authorization_endpoint": "https://id.test/authorize",
      "token_endpoint": "https://id.test/token",
      "userinfo_endpoint": "https://id.test/me",
      "end_session_endpoint": "https://id.test/out",
      "jwks_uri": "https://id.test/keys",
    });
    let more = more.as_object().expect("an object").clone();
    said.as_object_mut().expect("an object").extend(more);
    let address = format!("{ISSUER}/.well-known/openid-configuration");
    web.set(&address, move |_| (200, said.clone()));
  }

  async fn verify(provider: &Provider, token: &str) -> Result<Value, NotGood> {
    let token = Unchecked::read(token)?;
    let algorithm = token.algorithm_of(&Algorithm::all(false))?;
    provider.verify(token, algorithm).await
  }

  #[tokio::test]
  async fn finds_the_keys_and_notices_new_ones() {
    let web = Arc::new(Pretend::default());
    describe(&web, json!({}));
    let (old, new) = (Signer::new("old"), Signer::new("new"));
    let keys = json!({"keys": [old.jwk()]});
    web.set("https://id.test/keys", move |_| (200, keys.clone()));
    let provider = Provider::new(ISSUER.to_owned(), Arc::<Pretend>::clone(&web), None);
    let claims = json!({"sub": "kim"});
    for _ in 0..3 {
      let good = verify(&provider, &old.sign(&claims)).await;
      assert_eq!(good, Ok(claims.clone()));
    }
    assert_eq!(web.count("https://id.test/keys"), 1);
    let both = json!({"keys": [old.jwk(), new.jwk()]});
    web.set("https://id.test/keys", move |_| (200, both.clone()));
    // Anybody can come with a name of a key that doesn't exist, so this isn't asked each time.
    let refused = Err(NotGood::Refused(Refusal::UnknownKey));
    assert_eq!(verify(&provider, &new.sign(&claims)).await, refused);
    assert_eq!(web.count("https://id.test/keys"), 1);
    let later = provider.fetch_keys().await.expect("a place");
    provider.keys.renew(later, true).await.expect("keys");
    assert_eq!(verify(&provider, &new.sign(&claims)).await, Ok(claims));
  }

  #[tokio::test]
  async fn without_keys_it_says_that_it_doesnt_know() {
    let web = Arc::new(Pretend::default());
    let provider = Provider::new(ISSUER.to_owned(), Arc::<Pretend>::clone(&web), None);
    let token = Signer::new("a").sign(&json!({}));
    let answer = verify(&provider, &token).await;
    assert!(matches!(answer, Err(NotGood::Unable(_))), "{answer:?}");
  }

  #[test]
  fn believes_only_the_provider_it_asked() {
    let said = |issuer: &str, token: &str| json!({"issuer": issuer, "token_endpoint": token});
    let places = Places::read(&said(ISSUER, "https://x.test/token"), ISSUER);
    assert!(places.expect("places").token.is_some());
    let places = Places::read(&said(ISSUER, "http://x.test/token"), ISSUER);
    assert!(places.expect("places").token.is_none(), "not encrypted");
    assert!(Places::read(&said("https://evil.test", "https://x.test"), ISSUER).is_err());
    let place = for_oauth("https://id.test/realm/").expect("an address");
    let wanted = "https://id.test/.well-known/oauth-authorization-server/realm";
    assert_eq!(place.to_string(), wanted);
  }
}
