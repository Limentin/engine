//! People sign in at an identity provider (`OpenID Connect`), and the gateway remembers them. The
//! browser only gets a random number: tokens never leave the gateway for it.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use http::Uri;
use limentin_config::{Algorithm, SignIn as Config};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::jwt::{Demands, Refusal, Unchecked, is_kind, name_in};
use crate::keys::hash;
use crate::provider::{NotGood, Places, Provider, read_secret};
use crate::sessions::{Session, Sessions, Tokens, Who};
use crate::web::{AnyWeb, ClientName, as_query, ask_for_token, plain, read_json, value_of};

/// How long somebody may take to sign in.
const ATTEMPT: Duration = Duration::from_secs(600);
/// Questions to the provider at the same time. Anybody can come back with a wrong answer.
const QUESTIONS: usize = 64;
/// A longer address of the page is forgotten, because it has to fit into a cookie.
const LONGEST_RETURN: usize = 2000;
/// For the clocks of the provider and ours.
const LEEWAY: Duration = Duration::from_secs(60);
/// Without a word from the provider, it is asked again after this time.
const USUAL: Duration = Duration::from_secs(300);
const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Why somebody isn't signed in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NoEntry {
  /// The visitor may read it.
  Refused(String),
  /// For the log. The visitor only hears that it doesn't work now.
  Unable(String),
}

impl From<NotGood> for NoEntry {
  fn from(why: NotGood) -> Self {
    match why {
      NotGood::Refused(refusal) => Self::Unable(format!("the token of the provider: {refusal}")),
      NotGood::Unable(error) => Self::Unable(error),
    }
  }
}

/// Where a browser goes next, and the cookies that it gets.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Go {
  pub to: String,
  pub cookies: Vec<String>,
}

/// How the visitor sees the gateway: `https://wiki.example.com`.
#[derive(Clone, Copy, Debug)]
pub struct Here<'a> {
  pub scheme: &'a str,
  pub host: &'a str,
}

impl Here<'_> {
  fn base(&self) -> String {
    format!("{}://{}", self.scheme, self.host.to_ascii_lowercase())
  }

  fn is_safe(&self) -> bool {
    self.scheme == "https"
  }
}

pub struct SignIn {
  pub config: Config,
  secret: Option<String>,
  provider: Provider,
  /// Seals what a browser keeps while its visitor signs in.
  seal: Arc<RandomizedNonceKey>,
  sessions: Sessions,
  questions: Semaphore,
}

fn random() -> Result<String, NoEntry> {
  let mut bytes = [0; 32];
  let filled = getrandom::fill(&mut bytes);
  filled.map_err(|error| NoEntry::Unable(error.to_string()))?;
  Ok(BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

fn now() -> u64 {
  let now = SystemTime::now().duration_since(UNIX_EPOCH);
  now.unwrap_or_default().as_secs()
}

impl SignIn {
  /// `seal` is the key that several gateways have in common.
  ///
  /// # Errors
  /// When the secret can't be read, or the system has no random numbers.
  pub fn new(
    config: Config,
    web: AnyWeb,
    seal: Option<[u8; 32]>,
    before: Option<&Self>,
  ) -> Result<Self, String> {
    let secret = config.client_secret_file.as_ref();
    // Nobody has to sign in again because of another option.
    let is_same = |before: &&Self| {
      before.config.issuer == config.issuer && before.config.client_id == config.client_id
    };
    let before = before.filter(is_same);
    let mut key = [0; 32];
    getrandom::fill(&mut key).map_err(|error| error.to_string())?;
    let is_random = seal.is_none();
    let key = seal.unwrap_or(key);
    let seal = match before {
      Some(before) if is_random => Arc::clone(&before.seal),
      _ => Arc::new(RandomizedNonceKey::new(&AES_256_GCM, &key).map_err(|_| "no key")?),
    };
    Ok(Self {
      secret: secret.map(|file| read_secret(file)).transpose()?,
      provider: Provider::new(config.issuer.address.clone(), web, None),
      seal,
      sessions: Sessions::new(
        config.sessions,
        config.idle,
        config.longest,
        before.map(|before| &before.sessions),
      ),
      questions: Semaphore::new(QUESTIONS),
      config,
    })
  }

  /// With this in front, a browser takes the cookie only over https and from this very host.
  fn cookie_name(&self, here: Here<'_>, state: Option<&str>) -> String {
    let start = if here.is_safe() { "__Host-" } else { "" };
    let end = state.and_then(|state| state.get(..8));
    let end = end.map_or_else(String::new, |end| format!("-{end}"));
    format!("{start}{}{end}", self.config.cookie)
  }

  fn cookie(
    &self,
    here: Here<'_>,
    state: Option<&str>,
    value: &str,
    seconds: Option<u64>,
  ) -> String {
    let secure = if here.is_safe() { "; Secure" } else { "" };
    let age = seconds.map_or_else(String::new, |seconds| format!("; Max-Age={seconds}"));
    format!(
      "{}={value}; Path=/; HttpOnly; SameSite=Lax{secure}{age}",
      self.cookie_name(here, state)
    )
  }

  /// The name of the cookie with the session.
  #[must_use]
  pub fn session_cookie(&self, here: Here<'_>) -> String {
    self.cookie_name(here, None)
  }

  /// The name of a cookie that a browser keeps while its visitor signs in starts like this.
  #[must_use]
  pub fn is_ours(&self, name: &str) -> bool {
    let name = name.strip_prefix("__Host-").unwrap_or(name);
    let rest = name.strip_prefix(self.config.cookie.as_str());
    rest.is_some_and(|rest| rest.is_empty() || (rest.len() == 9 && rest.starts_with('-')))
  }

  /// Tells a browser to forget cookies of ours.
  #[must_use]
  pub fn forget(here: Here<'_>, name: &str) -> String {
    let secure = if here.is_safe() { "; Secure" } else { "" };
    format!("{name}=; Path=/; HttpOnly; SameSite=Lax{secure}; Max-Age=0")
  }

  fn seal(&self, text: &str) -> Result<String, NoEntry> {
    let mut bytes = text.as_bytes().to_vec();
    let about = Aad::from(self.config.name.as_str());
    let nonce = self.seal.seal_in_place_append_tag(about, &mut bytes);
    let nonce = nonce.map_err(|_| NoEntry::Unable("could not encrypt".to_owned()))?;
    Ok(BASE64_URL_SAFE_NO_PAD.encode([nonce.as_ref().as_slice(), &bytes].concat()))
  }

  fn unseal(&self, text: &str) -> Option<Value> {
    let mut bytes = BASE64_URL_SAFE_NO_PAD.decode(text).ok()?;
    let (nonce, sealed) = bytes.split_at_mut_checked(NONCE_LEN)?;
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    let about = Aad::from(self.config.name.as_str());
    let open = self.seal.open_in_place(nonce, about, sealed).ok()?;
    serde_json::from_slice(open).ok()
  }

  /// Sends the visitor to the provider. `page` is where they wanted to go.
  ///
  /// # Errors
  /// When the provider doesn't say where its page is.
  pub async fn begin(&self, here: Here<'_>, page: &str) -> Result<Go, NoEntry> {
    let places = self.provider.places().await.map_err(NoEntry::Unable)?;
    let place = places.sign_in.as_ref();
    let place = place.ok_or_else(|| self.lacks("a page to sign in"))?;
    let (state, nonce, verifier) = (random()?, random()?, random()?);
    // Browsers read `/\` as `//`, which is the start of another host.
    let is_elsewhere = page.starts_with("//") || page.starts_with("/\\");
    let is_page = page.starts_with('/') && !is_elsewhere && page.len() <= LONGEST_RETURN;
    let page = if is_page { page } else { "/" };
    let base = here.base();
    let remember = json!({
      "state": state, "nonce": nonce, "verifier": verifier, "page": page, "base": base,
      "time": now(),
    });
    let sealed = self.seal(&remember.to_string())?;
    let (back, scope) = (
      format!("{base}{}/done", self.config.path),
      self.config.scopes.join(" "),
    );
    let challenge = hash(&verifier);
    let mut asks = vec![
      ("response_type", "code"),
      ("client_id", self.config.client_id.as_str()),
      ("redirect_uri", &back),
      ("scope", &scope),
      ("state", &state),
      ("nonce", &nonce),
      ("code_challenge", &challenge),
      ("code_challenge_method", "S256"),
    ];
    let more = self.config.ask.iter();
    asks.extend(more.map(|(name, value)| (name.as_str(), value.as_str())));
    let cookie = self.cookie(here, Some(&state), &sealed, Some(ATTEMPT.as_secs()));
    Ok(Go {
      to: with_query(place, &as_query(asks)),
      cookies: vec![cookie],
    })
  }

  fn lacks(&self, what: &str) -> NoEntry {
    NoEntry::Unable(format!("{}: it has no {what}", self.provider.issuer))
  }

  /// The visitor comes back from the provider with an answer.
  ///
  /// # Errors
  /// When it isn't the end of what this browser began, or the provider doesn't let them in.
  pub async fn finish(
    &self,
    here: Here<'_>,
    query: &str,
    cookie: impl Fn(&str) -> Option<String>,
  ) -> Result<Go, NoEntry> {
    let refused = |text: &str| NoEntry::Refused(text.to_owned());
    let old = "this sign-in is too old, or began in another browser. Open the page again";
    let state = value_of(query, "state").filter(|state| {
      let mut bytes = state.bytes();
      state.len() == 43 && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    });
    let state = state.ok_or_else(|| refused(old))?;
    // Without its cookie, somebody could sign a visitor in as another person.
    let sealed = cookie(&self.cookie_name(here, Some(&state)));
    let remembered = sealed.and_then(|sealed| self.unseal(&sealed));
    let remembered = remembered.ok_or_else(|| refused(old))?;
    let text = |name: &str| {
      let value = remembered.get(name).and_then(Value::as_str);
      value.unwrap_or_default().to_owned()
    };
    let began = remembered.get("time").and_then(Value::as_u64);
    let is_young = began.is_some_and(|began| now().saturating_sub(began) <= ATTEMPT.as_secs());
    if text("state") != state || text("base") != here.base() || !is_young {
      return Err(refused(old));
    }
    let places = self.provider.places().await.map_err(NoEntry::Unable)?;
    match value_of(query, "iss") {
      Some(issuer) if issuer != self.provider.issuer => {
        return Err(refused("this answer is from another provider"));
      }
      None if places.names_itself => {
        return Err(refused("this answer doesn't say whom it is from"));
      }
      _ => {}
    }
    if let Some(error) = value_of(query, "error") {
      let text = format!("the provider doesn't let you in: {}", plain(&error));
      return Err(NoEntry::Refused(text));
    }
    let code = value_of(query, "code").ok_or_else(|| refused("there is no answer in it"))?;
    let session = self
      .fetch(&places, here, &code, &text("verifier"), &text("nonce"))
      .await?;
    let id = random()?;
    self.sessions.add(hash(&id), session);
    Ok(Go {
      to: text("page"),
      cookies: vec![
        self.cookie(here, None, &id, None),
        self.cookie(here, Some(&state), "", Some(0)),
      ],
    })
  }

  async fn ask(
    &self,
    places: &Places,
    form: &[(&str, &str)],
  ) -> Result<Result<Value, String>, NoEntry> {
    let address = places.token.as_ref();
    let address = address.ok_or_else(|| self.lacks("place for tokens"))?;
    let client = ClientName {
      id: &self.config.client_id,
      secret: self.secret.as_deref(),
      in_form: places.secret_in_form,
    };
    let asking = ask_for_token(&self.provider.web, address, client, form);
    asking.await.map_err(NoEntry::Unable)
  }

  /// Turns the code of the provider into a session.
  async fn fetch(
    &self,
    places: &Places,
    here: Here<'_>,
    code: &str,
    verifier: &str,
    nonce: &str,
  ) -> Result<Session, NoEntry> {
    let busy = |_| NoEntry::Unable("too many people sign in at the same time".to_owned());
    let _place = self.questions.try_acquire().map_err(busy)?;
    let back = format!("{}{}/done", here.base(), self.config.path);
    let form = [
      ("grant_type", "authorization_code"),
      ("code", code),
      ("redirect_uri", &back),
      ("code_verifier", verifier),
    ];
    let said = self.ask(places, &form).await?;
    let said = said.map_err(|error| {
      // Going back in the browser brings an old code.
      NoEntry::Refused(format!("the provider doesn't take this answer: {error}"))
    })?;
    let mut claims = self.identity(&said, Some(nonce)).await?;
    let tokens = Tokens::read(&said, USUAL);
    if self.config.user_info {
      let access = tokens.access.as_deref();
      self.learn_more(places, access, &mut claims).await?;
    }
    if name_in(&claims, &self.config.user).is_none() {
      let user = self.config.user.join(".");
      return Err(NoEntry::Unable(format!("the provider says no {user}")));
    }
    Ok(Session::new(claims, tokens))
  }

  /// Who it is, from a token with a good signature that was made for us, and for this sign-in.
  async fn identity(&self, said: &Value, nonce: Option<&str>) -> Result<Value, NoEntry> {
    let token = said.get("id_token").and_then(Value::as_str);
    let token =
      token.ok_or_else(|| self.lacks("word on who it is. Is the scope openid allowed?"))?;
    let claims = self.believe(token).await?;
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let is_for_us = text("azp").is_none_or(|client| client == self.config.client_id);
    let is_this_one = nonce.is_none() || text("nonce") == nonce;
    if !is_for_us || !is_this_one || text("sub").is_none_or(str::is_empty) {
      return Err(NotGood::Refused(Refusal::Holder).into());
    }
    Ok(claims)
  }

  async fn believe(&self, token: &str) -> Result<Value, NotGood> {
    let token = Unchecked::read(token)?;
    let algorithm = token.algorithm_of(&Algorithm::all(false))?;
    let claims = self.provider.verify(token, algorithm).await?;
    let demands = Demands {
      issuer: &self.provider.issuer,
      audience: std::slice::from_ref(&self.config.client_id),
      leeway: LEEWAY,
      now: SystemTime::now(),
    };
    demands.check(&claims)?;
    Ok(claims)
  }

  async fn learn_more(
    &self,
    places: &Places,
    token: Option<&str>,
    claims: &mut Value,
  ) -> Result<(), NoEntry> {
    let place = places.user_info.as_ref();
    let place = place.ok_or_else(|| self.lacks("place for user info"))?;
    let more = read_json(&self.provider.web, place, token).await;
    let more = more.map_err(NoEntry::Unable)?;
    if more.get("sub") != claims.get("sub") {
      return Err(NoEntry::Unable(format!(
        "{place}: it is about somebody else"
      )));
    }
    if let (Some(claims), Value::Object(more)) = (claims.as_object_mut(), more) {
      for (name, value) in more {
        // What is signed counts more.
        claims.entry(name).or_insert(value);
      }
    }
    Ok(())
  }

  /// Who has this session, if it is still good. Asks the provider from time to time whether they
  /// may still come in.
  pub async fn who(&self, id: &str) -> Option<Who> {
    self.who_has(&hash(id)).await
  }

  /// The hash of a session, if the provider has to be asked about it. Only one of several gateways
  /// may do that, because a token for it is often good only once.
  #[must_use]
  pub fn due(&self, id: &str) -> Option<String> {
    let key = hash(id);
    self.sessions.is_due(&key).then_some(key)
  }

  #[must_use]
  pub fn sessions(&self) -> &Sessions {
    &self.sessions
  }

  /// The same for the hash of a session.
  pub async fn who_has(&self, key: &str) -> Option<Who> {
    let session = self.sessions.find(key)?;
    if !session.is_due() {
      return session.who(&self.config.user);
    }
    let _one = session.renewing.lock().await;
    if session.is_due() {
      if !self.renew(&session).await {
        self.sessions.remove(key);
        return None;
      }
      self.sessions.is_new(key);
    }
    session.who(&self.config.user)
  }

  /// `false` if the session is over.
  async fn renew(&self, session: &Session) -> bool {
    let Some(refresh) = session.refresh_token() else {
      // Nobody can say more. The session goes on, unless backends need the token.
      session.wait(USUAL);
      return !self.config.passes_token;
    };
    let answer = async {
      let places = self.provider.places().await.map_err(NoEntry::Unable)?;
      let form = [("grant_type", "refresh_token"), ("refresh_token", &refresh)];
      let said = match self.ask(&places, &form).await? {
        Ok(said) => said,
        Err(_) => return Ok(None),
      };
      let claims = match said.get("id_token") {
        Some(_) => Some(self.identity(&said, None).await?),
        None => None,
      };
      Ok::<_, NoEntry>(Some((said, claims)))
    };
    match answer.await {
      Ok(Some((said, claims))) => session.renew(Tokens::read(&said, USUAL), claims),
      // The provider doesn't know them any more.
      Ok(None) => false,
      Err(_) => {
        // It is down. Nobody has to sign in again because of that.
        session.wait(Duration::from_secs(30));
        true
      }
    }
  }

  /// Ends a session, here and at the provider.
  pub async fn out(&self, here: Here<'_>, id: Option<&str>) -> Go {
    let session = id.and_then(|id| self.sessions.remove(&hash(id)));
    let cookies = vec![self.cookie(here, None, "", Some(0))];
    let bye = format!("{}{}/bye", here.base(), self.config.path);
    let place = match self.provider.places().await {
      Ok(places) => places.sign_out.clone(),
      Err(_) => None,
    };
    let Some(place) = place.filter(|_| session.is_some()) else {
      return Go { to: bye, cookies };
    };
    let token = session.and_then(|session| session.id_token());
    let mut asks = vec![
      ("client_id", self.config.client_id.as_str()),
      ("post_logout_redirect_uri", &bye),
    ];
    asks.extend(token.as_deref().map(|token| ("id_token_hint", token)));
    Go {
      to: with_query(&place, &as_query(asks)),
      cookies,
    }
  }

  /// The provider itself says that somebody signed out. Returns how many sessions ended.
  ///
  /// # Errors
  /// When it isn't from the provider.
  pub async fn hear_out(&self, form: &str) -> Result<usize, NotGood> {
    let token = value_of(form, "logout_token").ok_or(Refusal::Missing)?;
    let head = Unchecked::read(&token)?.head;
    let claims = self.believe(&token).await?;
    let is_event = claims
      .get("events")
      .and_then(|events| events.get(LOGOUT_EVENT))
      .is_some();
    let is_named =
      head.get("typ").is_none() || is_kind(&head, "logout+jwt") || is_kind(&head, "jwt");
    // With a nonce, it could be the token of a sign-in.
    if !is_event || !is_named || claims.get("nonce").is_some() {
      return Err(Refusal::Kind.into());
    }
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    match (text("sid"), text("sub")) {
      (Some(id), _) => Ok(self.sessions.end("sid", id)),
      (None, Some(user)) => Ok(self.sessions.end("sub", user)),
      (None, None) => Err(Refusal::Malformed.into()),
    }
  }

  /// Ends all sessions of a user. Returns how many there were.
  pub fn end_user(&self, user: &str) -> usize {
    self.sessions.end_where(|session| {
      let who = session.who(&self.config.user);
      who.is_some_and(|who| who.user.as_deref() == Some(user))
    })
  }

  pub fn count(&self) -> usize {
    self.sessions.count()
  }
}

fn with_query(place: &Uri, query: &str) -> String {
  let more = if place.query().is_some() { '&' } else { '?' };
  format!("{place}{more}{query}")
}

#[cfg(test)]
mod tests {
  use std::collections::{BTreeMap, HashMap};
  use std::sync::Mutex;

  use limentin_config::Issuer;

  use super::*;
  use crate::jwt::tests::{Signer, seconds};
  use crate::provider::tests::{ISSUER, Pretend, describe};

  const HERE: Here<'_> = Here {
    scheme: "https",
    host: "Wiki.test",
  };

  /// A browser: its cookies.
  #[derive(Default)]
  struct Browser(HashMap<String, String>);

  impl Browser {
    fn take(&mut self, go: &Go) {
      for cookie in &go.cookies {
        assert!(
          cookie.contains("; HttpOnly; SameSite=Lax; Secure"),
          "{cookie}"
        );
        let pair = cookie.split(';').next().expect("a pair");
        let (name, value) = pair.split_once('=').expect("a value");
        assert!(name.starts_with("__Host-sign-in"), "{name}");
        if value.is_empty() {
          self.0.remove(name);
        } else {
          self.0.insert(name.to_owned(), value.to_owned());
        }
      }
    }

    fn get(&self, name: &str) -> Option<String> {
      self.0.get(name).cloned()
    }

    fn session(&self) -> String {
      self.get("__Host-sign-in").expect("a session")
    }
  }

  /// A gateway with a provider that says what `claims` has.
  struct World {
    sign_in: SignIn,
    web: Arc<Pretend>,
    signer: Arc<Signer>,
    claims: Arc<Mutex<Value>>,
  }

  fn world(more: Value, change: impl FnOnce(&mut Config)) -> World {
    let web: Arc<Pretend> = Arc::default();
    describe(&web, more);
    let signer = Arc::new(Signer::new("k"));
    let keys = json!({"keys": [signer.jwk()]});
    web.set("https://id.test/keys", move |_| (200, keys.clone()));
    let claims = Arc::new(Mutex::new(json!({})));
    let (key, said) = (Arc::clone(&signer), Arc::clone(&claims));
    web.set("https://id.test/token", move |_| {
      let mut claims = json!({
        "iss": ISSUER, "aud": "wiki", "sub": "kim", "sid": "s1", "exp": seconds() + 60,
      });
      let more = said.lock().expect("a lock").clone();
      let all = claims.as_object_mut().expect("an object");
      all.extend(more.as_object().expect("an object").clone());
      let token = key.sign(&claims);
      let more = json!({"id_token": token, "access_token": "at", "refresh_token": "rt"});
      (200, more)
    });
    let mut config = Config {
      name: "staff".try_into().expect("a name"),
      issuer: Issuer {
        address: ISSUER.to_owned(),
        authorities: None,
      },
      client_id: "wiki".to_owned(),
      client_secret_file: None,
      scopes: vec!["openid".to_owned()],
      ask: BTreeMap::from([("prompt".to_owned(), "login".to_owned())]),
      path: "/.sign-in".to_owned(),
      cookie: "sign-in".to_owned(),
      user: vec!["sub".to_owned()],
      user_info: false,
      idle: Duration::from_secs(60),
      longest: Duration::from_secs(600),
      sessions: 100,
      passes_token: false,
    };
    change(&mut config);
    let sign_in = SignIn::new(config, Arc::<Pretend>::clone(&web), None, None).expect("a sign-in");
    World {
      sign_in,
      web,
      signer,
      claims,
    }
  }

  impl World {
    fn say(&self, claims: Value) {
      *self.claims.lock().expect("a lock") = claims;
    }

    /// The visitor goes to the provider, which sends them back with a query.
    async fn begin(&self, browser: &mut Browser, page: &str) -> String {
      let go = self.sign_in.begin(HERE, page).await.expect("a place");
      browser.take(&go);
      let (place, query) = go.to.split_once('?').expect("a query");
      assert_eq!(place, "https://id.test/authorize");
      let value = |name: &str| value_of(query, name).expect(name);
      assert_eq!(value("redirect_uri"), "https://wiki.test/.sign-in/done");
      assert_eq!(value("code_challenge_method"), "S256");
      assert_eq!(value("prompt"), "login");
      self.say(json!({"nonce": value("nonce")}));
      format!("code=c1&state={}", value("state"))
    }

    async fn finish(&self, browser: &Browser, query: &str) -> Result<Go, NoEntry> {
      let cookie = |name: &str| browser.get(name);
      self.sign_in.finish(HERE, query, cookie).await
    }

    async fn signed_in(&self) -> Browser {
      let mut browser = Browser::default();
      let back = self.begin(&mut browser, "/").await;
      browser.take(&self.finish(&browser, &back).await.expect("a session"));
      browser
    }
  }

  #[tokio::test]
  async fn a_visitor_signs_in_and_comes_back_to_their_page() {
    let world = world(json!({}), |_| {});
    let mut browser = Browser::default();
    let back = world.begin(&mut browser, "/page?a=1").await;
    let go = world.finish(&browser, &back).await.expect("a session");
    assert_eq!(go.to, "/page?a=1");
    browser.take(&go);
    assert_eq!(browser.0.len(), 1, "only the session is left");
    let who = world.sign_in.who(&browser.session()).await;
    assert_eq!(who.expect("somebody").user.as_deref(), Some("kim"));
    assert_eq!(world.sign_in.who("something").await, None);
    let asked = world.web.asked.lock().expect("a lock").clone();
    let (_, form) = asked
      .iter()
      .find(|(one, _)| one.ends_with("/token"))
      .expect("a form");
    assert_eq!(value_of(form, "client_id").as_deref(), Some("wiki"));
    let verifier = value_of(form, "code_verifier").expect("a verifier");
    assert_eq!(verifier.len(), 43);
  }

  #[tokio::test]
  async fn nobody_is_signed_in_with_the_answer_of_somebody_else() {
    let world = world(json!({}), |_| {});
    let (mut victim, mut thief) = (Browser::default(), Browser::default());
    let theirs = world.begin(&mut thief, "/").await;
    let own = world.begin(&mut victim, "/").await;
    let refused = |answer: Result<Go, NoEntry>| {
      assert!(matches!(answer, Err(NoEntry::Refused(_))), "{answer:?}");
    };
    refused(world.finish(&victim, &theirs).await);
    refused(world.finish(&Browser::default(), &own).await);
    refused(world.finish(&victim, "code=c1").await);
    refused(world.finish(&victim, &format!("{own}&state=x")).await);
    refused(
      world
        .finish(&victim, &format!("{own}&iss=https%3A%2F%2Fevil.test"))
        .await,
    );
    refused(
      world
        .finish(&victim, &format!("{own}&error=access_denied"))
        .await,
    );
    // The cookie of another host, with the same state.
    let elsewhere = Here {
      host: "other.test",
      ..HERE
    };
    let cookie = |name: &str| victim.get(name);
    refused(world.sign_in.finish(elsewhere, &own, cookie).await);
    assert_eq!(world.web.count("https://id.test/token"), 0);
    assert!(world.finish(&victim, &own).await.is_ok());
  }

  #[tokio::test]
  async fn a_provider_that_names_itself_always_does() {
    let more = json!({"authorization_response_iss_parameter_supported": true});
    let world = world(more, |_| {});
    let mut browser = Browser::default();
    let back = world.begin(&mut browser, "/").await;
    assert!(world.finish(&browser, &back).await.is_err());
    let named = format!("{back}&iss={}", crate::web::encode(ISSUER));
    assert!(world.finish(&browser, &named).await.is_ok());
  }

  #[tokio::test]
  async fn a_token_for_something_else_is_no_sign_in() {
    let world = world(json!({}), |_| {});
    for claims in [
      json!({"nonce": "other"}),
      json!({"aud": "shop"}),
      json!({"azp": "shop"}),
      json!({"iss": "https://evil.test"}),
      json!({"exp": seconds() - 100}),
      json!({"sub": ""}),
    ] {
      let mut browser = Browser::default();
      let back = world.begin(&mut browser, "/").await;
      let mut all = world.claims.lock().expect("a lock").clone();
      let change = claims.as_object().expect("an object").clone();
      all.as_object_mut().expect("an object").extend(change);
      world.say(all);
      let answer = world.finish(&browser, &back).await;
      assert!(
        matches!(answer, Err(NoEntry::Unable(_))),
        "{claims}: {answer:?}"
      );
    }
  }

  #[tokio::test]
  async fn a_page_elsewhere_is_never_the_way_back() {
    let world = world(json!({}), |_| {});
    let long = format!("/{}", "a".repeat(LONGEST_RETURN));
    for page in [
      "//evil.test",
      "/\\evil.test",
      "https://evil.test",
      "",
      &long,
    ] {
      let mut browser = Browser::default();
      let back = world.begin(&mut browser, page).await;
      let go = world.finish(&browser, &back).await.expect("a session");
      assert_eq!(go.to, "/", "{page}");
    }
  }

  #[tokio::test]
  async fn signing_out_ends_it_here_and_there() {
    let world = world(json!({}), |_| {});
    let browser = world.signed_in().await;
    let id = browser.session();
    let go = world.sign_in.out(HERE, Some(&id)).await;
    let (place, query) = go.to.split_once('?').expect("a query");
    assert_eq!(place, "https://id.test/out");
    assert!(value_of(query, "id_token_hint").is_some());
    let back = value_of(query, "post_logout_redirect_uri");
    assert_eq!(back.as_deref(), Some("https://wiki.test/.sign-in/bye"));
    // A copy of the cookie is worth nothing now.
    assert_eq!(world.sign_in.who(&id).await, None);
    let go = world.sign_in.out(HERE, Some(&id)).await;
    assert_eq!(go.to, "https://wiki.test/.sign-in/bye");
  }

  #[tokio::test]
  async fn the_provider_can_end_a_session() {
    let world = world(json!({}), |_| {});
    let id = world.signed_in().await.session();
    let token = |change: Value| {
      let mut claims = json!({
        "iss": ISSUER, "aud": "wiki", "exp": seconds() + 60, "sid": "s1",
        "events": {LOGOUT_EVENT: {}},
      });
      let change = change.as_object().expect("an object").clone();
      claims.as_object_mut().expect("an object").extend(change);
      let head = json!({"typ": "logout+jwt"});
      format!("logout_token={}", world.signer.sign_with(head, &claims))
    };
    for wrong in [
      json!({"events": {}}),
      json!({"nonce": "n"}),
      json!({"iss": "https://evil.test"}),
      json!({"sid": null}),
    ] {
      assert!(world.sign_in.hear_out(&token(wrong)).await.is_err());
    }
    assert_eq!(
      world.sign_in.hear_out(&token(json!({"sid": "s2"}))).await,
      Ok(0)
    );
    assert!(world.sign_in.who(&id).await.is_some());
    assert_eq!(world.sign_in.hear_out(&token(json!({}))).await, Ok(1));
    assert_eq!(world.sign_in.who(&id).await, None);
    let id = world.signed_in().await.session();
    assert_eq!(world.sign_in.end_user("kim"), 1);
    assert_eq!(world.sign_in.who(&id).await, None);
  }

  #[tokio::test]
  async fn whoever_the_provider_forgets_is_out() {
    let world = world(json!({}), |_| {});
    let id = world.signed_in().await.session();
    let session = world.sign_in.sessions.find(&hash(&id)).expect("a session");
    let before = world.web.count("https://id.test/token");
    // The provider has no news for a renewal without a nonce.
    world.say(json!({"name": "Kim"}));
    session.wait(Duration::ZERO);
    let who = world.sign_in.who(&id).await.expect("somebody");
    assert_eq!(who.claims["name"], "Kim");
    assert_eq!(world.web.count("https://id.test/token"), before + 1);
    world.web.set("https://id.test/token", |_| (503, json!({})));
    session.wait(Duration::ZERO);
    assert!(world.sign_in.who(&id).await.is_some(), "it is only down");
    let gone = |_: &http::Request<bytes::Bytes>| (400, json!({"error": "invalid_grant"}));
    world.web.set("https://id.test/token", gone);
    session.wait(Duration::ZERO);
    assert_eq!(world.sign_in.who(&id).await, None);
  }

  #[tokio::test]
  async fn asks_for_what_the_token_doesnt_say() {
    let world = world(json!({}), |config| {
      config.user_info = true;
      config.user = vec!["email".to_owned()];
    });
    let me = |sub: &'static str| {
      move |request: &http::Request<bytes::Bytes>| {
        assert_eq!(request.headers()["authorization"], "Bearer at");
        (200, json!({"sub": sub, "email": "kim@test", "iss": "x"}))
      }
    };
    world.web.set("https://id.test/me", me("kim"));
    let id = world.signed_in().await.session();
    let who = world.sign_in.who(&id).await.expect("somebody");
    assert_eq!(who.user.as_deref(), Some("kim@test"));
    assert_eq!(who.claims["iss"], ISSUER);
    world.web.set("https://id.test/me", me("lee"));
    let mut browser = Browser::default();
    let back = world.begin(&mut browser, "/").await;
    assert!(world.finish(&browser, &back).await.is_err());
  }
}
