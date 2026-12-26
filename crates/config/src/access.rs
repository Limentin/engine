//! Who may come in, and with what the gateway gets in elsewhere.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::{HeaderName, HeaderValue, Method, Uri};
use limentin_base::{Name, Utc};
use limentin_expression::{Moment, Template};

use crate::check::{Result, above_zero, check_name, count, seconds, wrong};
use crate::check_rule::{Names, header};
use crate::file_access as file;

/// How a token is signed.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Algorithm {
  Rs256,
  Rs384,
  Rs512,
  Ps256,
  Ps384,
  Ps512,
  Es256,
  Es384,
  Es512,
  Ed25519,
  /// A quantum computer can't fake these three (RFC 9964).
  MlDsa44,
  MlDsa65,
  MlDsa87,
  /// With a secret that both sides know.
  Hs256,
  Hs384,
  Hs512,
}

const ALGORITHMS: [(&str, Algorithm); 17] = [
  ("RS256", Algorithm::Rs256),
  ("RS384", Algorithm::Rs384),
  ("RS512", Algorithm::Rs512),
  ("PS256", Algorithm::Ps256),
  ("PS384", Algorithm::Ps384),
  ("PS512", Algorithm::Ps512),
  ("ES256", Algorithm::Es256),
  ("ES384", Algorithm::Es384),
  ("ES512", Algorithm::Es512),
  ("Ed25519", Algorithm::Ed25519),
  // The older name of the same.
  ("EdDSA", Algorithm::Ed25519),
  ("ML-DSA-44", Algorithm::MlDsa44),
  ("ML-DSA-65", Algorithm::MlDsa65),
  ("ML-DSA-87", Algorithm::MlDsa87),
  ("HS256", Algorithm::Hs256),
  ("HS384", Algorithm::Hs384),
  ("HS512", Algorithm::Hs512),
];

impl Algorithm {
  #[must_use]
  pub fn parse(name: &str) -> Option<Self> {
    let mut all = ALGORITHMS.iter();
    all.find(|(known, _)| *known == name).map(|(_, one)| *one)
  }

  /// Whether whoever can check a signature can also make one.
  #[must_use]
  pub fn is_shared(self) -> bool {
    matches!(self, Self::Hs256 | Self::Hs384 | Self::Hs512)
  }

  /// All of one kind.
  #[must_use]
  pub fn all(shared: bool) -> Vec<Self> {
    let all = ALGORITHMS.iter().map(|(_, one)| *one);
    all.filter(|one| one.is_shared() == shared).collect()
  }
}

/// Whoever says who somebody is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Issuer {
  /// Its address, letter by letter as in its tokens.
  pub address: String,
  /// Who signs its certificate, in PEM. Without it, those that the system trusts.
  pub authorities: Option<PathBuf>,
}

/// Which signed tokens (JWT) are good.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tokens {
  pub name: Name,
  pub issuer: Issuer,
  /// One of them has to be in the token. Empty: nobody looks.
  pub audience: Vec<String>,
  pub keys: TokenKeys,
  pub algorithms: Vec<Algorithm>,
  /// What the token has to say that it is, such as `at+jwt`.
  pub kind: Option<String>,
  /// Where the token is. Without it, in `Authorization`.
  pub from: Option<Template>,
  /// The value of the token that names the user.
  pub user: Vec<String>,
  /// How wrong the clocks may be.
  pub leeway: Duration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TokenKeys {
  /// Where the issuer says they are.
  Issuer,
  Address(Uri),
  File(PathBuf),
  Secret(PathBuf),
}

/// People sign in at a provider with `OpenID Connect`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignIn {
  pub name: Name,
  pub issuer: Issuer,
  pub client_id: String,
  pub client_secret_file: Option<PathBuf>,
  pub scopes: Vec<String>,
  /// More values for the page of the provider.
  pub ask: BTreeMap<String, String>,
  /// Below it are the addresses of the gateway for it, on every host that uses it.
  pub path: String,
  pub cookie: String,
  /// The value that names the user.
  pub user: Vec<String>,
  /// Also asks the provider for what isn't in the token.
  pub user_info: bool,
  /// A session that nobody uses ends after this time, and every one after the second.
  pub idle: Duration,
  pub longest: Duration,
  /// How many sessions there can be.
  pub sessions: usize,
  /// The backend gets the token of the user in `Authorization`.
  pub passes_token: bool,
}

/// Programs come in with a key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApiKeys {
  pub name: Name,
  /// Lines of `name:hash` or `name:hash:plan`, as `limentin key` writes them.
  pub file: PathBuf,
  /// Where the key is. Without it, in `X-API-Key`.
  pub from: Option<Template>,
  pub plans: BTreeMap<String, Quota>,
  /// Remembers over a restart how much of a quota is used up.
  pub usage_file: Option<PathBuf>,
}

/// Requests in each period, which starts at midnight, the full hour and so on, in UTC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Quota {
  pub requests: u32,
  pub per: Period,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Period {
  Minute,
  Hour,
  Day,
  Month,
}

const DAY: u64 = 24 * 60 * 60;

impl Period {
  pub(crate) fn parse(place: &str, text: &str) -> Result<Self> {
    Ok(match text {
      "minute" => Self::Minute,
      "hour" => Self::Hour,
      "day" => Self::Day,
      "month" => Self::Month,
      other => {
        return wrong(format!(
          "{place}: per is minute, hour, day or month, not {other:?}"
        ));
      }
    })
  }

  /// The first second of the period around `now`, and the first one after it, since 1970.
  #[must_use]
  pub fn around(self, now: SystemTime) -> (u64, u64) {
    let seconds = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let every = |length: u64| {
      let start = seconds - seconds % length;
      (start, start + length)
    };
    match self {
      Self::Minute => every(60),
      Self::Hour => every(60 * 60),
      Self::Day => every(DAY),
      Self::Month => {
        let day = |day: u64| {
          let date = Utc::from(UNIX_EPOCH + Duration::from_secs(day * DAY)).date();
          date
            .rsplit('-')
            .next()
            .and_then(|day| day.parse::<u64>().ok())
        };
        let today = seconds / DAY;
        let start = (today + 1).saturating_sub(day(today).unwrap_or(1));
        let end = (start + 28..=start + 31).find(|next| day(*next) == Some(1));
        (start * DAY, end.unwrap_or(start + 31) * DAY)
      }
    }
  }
}

/// What the gateway shows to a backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Credentials {
  pub name: Name,
  pub header: HeaderName,
  /// Stands in front, such as `Bearer `.
  pub before: String,
  pub kind: CredentialKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CredentialKind {
  File(PathBuf),
  Password {
    user: String,
    file: PathBuf,
  },
  /// A token that the gateway gets for itself, and renews (client credentials of OAuth).
  Token {
    address: Uri,
    client_id: String,
    client_secret_file: PathBuf,
    scopes: Vec<String>,
    ask: BTreeMap<String, String>,
    authorities: Option<PathBuf>,
  },
}

/// An address that expires, and that nobody can change.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedLink {
  pub secret_file: PathBuf,
  /// Whom it is for, such as `${client}`.
  pub whom: Option<Template>,
}

/// Which other websites may read the answers in a browser.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Cors {
  pub origins: Vec<Origin>,
  pub methods: Vec<Method>,
  pub headers: Vec<HeaderName>,
  pub shows: Vec<HeaderName>,
  /// With the cookies of the visitor.
  pub credentials: bool,
  /// How long a browser may remember it.
  pub remember: Duration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Origin {
  Any,
  /// `https://app.example.com`
  Exact(String),
  /// `https://*.example.com` as its scheme, `.example.com` and maybe a port.
  Below(String, String),
}

impl Origin {
  fn check(place: &str, text: &str) -> Result<Self> {
    if text == "*" {
      return Ok(Self::Any);
    }
    let is_host = |host: &str| {
      host
        .parse::<http::uri::Authority>()
        .is_ok_and(|all| all.as_str() == host && !host.contains(['@', '*']))
    };
    let lower = text.to_ascii_lowercase();
    let parts = lower.split_once("://");
    match parts.filter(|(scheme, _)| matches!(*scheme, "http" | "https")) {
      Some((scheme, host)) => match host.strip_prefix("*.") {
        Some(end) if is_host(end) => Ok(Self::Below(format!("{scheme}://"), format!(".{end}"))),
        None if is_host(host) => Ok(Self::Exact(lower)),
        _ => wrong(format!("{place}: {text:?} is no website")),
      },
      None => wrong(format!(
        "{place}: {text:?} is no website, write for example https://app.example.com"
      )),
    }
  }

  /// Whether it is the one in the header `Origin`.
  #[must_use]
  pub fn is(&self, origin: &str) -> bool {
    match self {
      Self::Any => true,
      Self::Exact(own) => own == origin,
      Self::Below(scheme, end) => origin
        .strip_prefix(scheme.as_str())
        .and_then(|host| host.strip_suffix(end.as_str()))
        .is_some_and(|start| !start.is_empty() && !start.contains(['/', '@', ':'])),
    }
  }
}

/// `${...}` that is known when the head of the request is there.
pub fn early(names: &Names, what: &str, text: Option<&String>) -> Result<Option<Template>> {
  let Some(text) = text else { return Ok(None) };
  let template = names.template(what, text)?;
  if template.moment() != Moment::Request || template.uses_found() {
    return wrong(format!(
      "{what}: {text:?} must be known when the request comes"
    ));
  }
  Ok(Some(template))
}

/// An address that secrets go to, or that keys come from.
fn address(what: &str, text: &str) -> Result<Uri> {
  let uri = text.parse::<Uri>();
  let is_safe = |uri: &Uri| {
    let host = uri.host().unwrap_or_default();
    match uri.scheme_str() {
      Some("https") => !host.is_empty(),
      // Nobody can listen inside of this computer.
      Some("http") => matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
      _ => false,
    }
  };
  match uri {
    Ok(uri) if is_safe(&uri) => Ok(uri),
    _ => wrong(format!(
      "{what}: {text:?} must be an address with https. http is only for this computer"
    )),
  }
}

fn issuer(what: &str, text: String, authorities: Option<String>) -> Result<Issuer> {
  let uri = address(&format!("{what}: issuer"), &text)?;
  if uri.query().is_some() || text.contains('#') {
    return wrong(format!("{what}: an issuer has no ? and no #"));
  }
  Ok(Issuer {
    address: text,
    authorities: authorities.map(PathBuf::from),
  })
}

fn claim(what: &str, text: &str) -> Result<Vec<String>> {
  let steps: Vec<String> = text.split('.').map(str::to_owned).collect();
  if steps.iter().any(String::is_empty) {
    return wrong(format!("{what}: user {text:?} is no name of a value"));
  }
  Ok(steps)
}

pub fn check_tokens(tokens: file::Tokens, names: &Names) -> Result<Tokens> {
  let name = check_name("tokens", &tokens.name)?;
  let what = format!("tokens {name}");
  let keys = match (tokens.keys_file, tokens.keys_url, tokens.secret_file) {
    (None, None, None) => TokenKeys::Issuer,
    (Some(file), None, None) => TokenKeys::File(file.into()),
    (None, Some(url), None) => TokenKeys::Address(address(&what, &url)?),
    (None, None, Some(file)) => TokenKeys::Secret(file.into()),
    _ => {
      return wrong(format!(
        "{what}: write only one of keys_file, keys_url and secret_file"
      ));
    }
  };
  let is_shared = matches!(keys, TokenKeys::Secret(_));
  let algorithms = match tokens.algorithms {
    None => Algorithm::all(is_shared),
    Some(names) => {
      let mut algorithms = Vec::new();
      for name in names.0 {
        match Algorithm::parse(&name) {
          // Or anybody could sign with the public key as if it were the secret.
          Some(one) if one.is_shared() == is_shared => algorithms.push(one),
          Some(_) => {
            return wrong(format!(
              "{what}: {name} needs {}",
              if is_shared {
                "public keys, and here is a secret"
              } else {
                "a secret_file"
              }
            ));
          }
          None => return wrong(format!("{what}: there is no algorithm {name:?}")),
        }
      }
      algorithms
    }
  };
  let Some(audience) = tokens.audience else {
    return wrong(format!(
      "{what}: it needs audience, or tokens for other services would be good here too. \
       With audience = [] nobody looks"
    ));
  };
  Ok(Tokens {
    issuer: issuer(&what, tokens.issuer, tokens.authorities)?,
    audience: audience.0,
    keys,
    algorithms,
    kind: tokens.kind,
    from: early(names, &what, tokens.from.as_ref())?,
    user: claim(&what, &tokens.user)?,
    leeway: match tokens.leeway_seconds {
      leeway @ 0..=300 => Duration::from_secs(u64::from(leeway)),
      _ => return wrong(format!("{what}: leeway_seconds is at most 300")),
    },
    name,
  })
}

pub fn check_sign_in(sign_in: file::SignIn) -> Result<SignIn> {
  let name = check_name("sign-in", &sign_in.name)?;
  let what = format!("sign-in {name}");
  let is_path = sign_in.path.starts_with('/')
    && sign_in.path.len() > 1
    && !sign_in.path.ends_with('/')
    && sign_in
      .path
      .bytes()
      .all(|byte| byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte));
  if !is_path {
    return wrong(format!(
      "{what}: path is for example /.sign-in, not {:?}",
      sign_in.path
    ));
  }
  let is_cookie = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte);
  if sign_in.cookie.is_empty() || !sign_in.cookie.bytes().all(is_cookie) {
    return wrong(format!(
      "{what}: {:?} can't be the name of a cookie",
      sign_in.cookie
    ));
  }
  if !sign_in.scopes.iter().any(|scope| scope == "openid") {
    return wrong(format!(
      "{what}: without the scope openid nobody says who signed in"
    ));
  }
  let ours = [
    "client_id",
    "code_challenge",
    "code_challenge_method",
    "nonce",
    "redirect_uri",
    "response_type",
    "response_mode",
    "scope",
    "state",
  ];
  if let Some(name) = sign_in
    .ask
    .keys()
    .find(|name| ours.contains(&name.as_str()))
  {
    return wrong(format!("{what}: ask can't have {name}, it is ours"));
  }
  let per_minute = |key: &str, value: u32, minutes: u32| {
    let what = format!("{what}: {key}");
    seconds(&what, value.saturating_mul(minutes).saturating_mul(60))
  };
  Ok(SignIn {
    issuer: issuer(&what, sign_in.issuer, sign_in.authorities)?,
    client_id: sign_in.client_id,
    client_secret_file: sign_in.client_secret_file.map(PathBuf::from),
    scopes: sign_in.scopes,
    ask: sign_in.ask,
    path: sign_in.path,
    cookie: sign_in.cookie,
    user: claim(&what, &sign_in.user)?,
    user_info: sign_in.user_info,
    idle: per_minute("idle_minutes", sign_in.idle_minutes, 1)?,
    longest: per_minute("longest_hours", sign_in.longest_hours, 60)?,
    sessions: count(&format!("{what}: sessions"), sign_in.sessions)?,
    passes_token: sign_in.pass_token,
    name,
  })
}

pub fn check_api_keys(keys: file::ApiKeys, names: &Names) -> Result<ApiKeys> {
  let name = check_name("api_keys", &keys.name)?;
  let what = format!("api_keys {name}");
  let mut plans = BTreeMap::new();
  for (plan, quota) in keys.plans {
    let place = format!("{what}: plan {plan}");
    let per = Period::parse(&place, &quota.per)?;
    let requests = above_zero(&format!("{place}: requests"), quota.requests)?;
    plans.insert(plan, Quota { requests, per });
  }
  if keys.usage_file.is_some() && plans.is_empty() {
    return wrong(format!("{what}: usage_file needs plans"));
  }
  Ok(ApiKeys {
    file: keys.file.into(),
    from: early(names, &what, keys.from.as_ref())?,
    plans,
    usage_file: keys.usage_file.map(PathBuf::from),
    name,
  })
}

pub fn check_credentials(written: file::Credentials) -> Result<Credentials> {
  let name = check_name("credentials", &written.name)?;
  let what = format!("credentials {name}");
  let header = header(&what, &written.header)?;
  let mut before = written.before;
  if HeaderValue::from_str(&before).is_err() {
    return wrong(format!("{what}: {before:?} can't be in a header"));
  }
  let kind = match (written.value_file, written.user, written.token_url) {
    (Some(file), None, None) => CredentialKind::File(file.into()),
    (None, Some(user), None) => {
      let Some(file) = written.password_file else {
        return wrong(format!("{what}: user needs password_file"));
      };
      if user.contains(':') {
        return wrong(format!("{what}: a user has no colon in the name"));
      }
      CredentialKind::Password {
        user,
        file: file.into(),
      }
    }
    (None, None, Some(url)) => {
      let (Some(client_id), Some(secret)) = (written.client_id, written.client_secret_file) else {
        return wrong(format!(
          "{what}: token_url needs client_id and client_secret_file"
        ));
      };
      if before.is_empty() {
        before = "Bearer ".to_owned();
      }
      CredentialKind::Token {
        address: address(&what, &url)?,
        client_id,
        client_secret_file: secret.into(),
        scopes: written.scopes,
        ask: written.ask,
        authorities: written.authorities.map(PathBuf::from),
      }
    }
    _ => {
      return wrong(format!(
        "{what}: it needs one of value_file, user with password_file, and token_url"
      ));
    }
  };
  Ok(Credentials {
    name,
    header,
    before,
    kind,
  })
}

pub fn check_signed_link(
  names: &Names,
  place: &str,
  link: &file::SignedLink,
) -> Result<SignedLink> {
  Ok(SignedLink {
    secret_file: PathBuf::from(&link.secret_file),
    whom: early(names, place, link.whom.as_ref())?,
  })
}

pub fn check_cors(place: &str, cors: file::Cors) -> Result<Cors> {
  let what = format!("{place}: cors");
  let origins = cors.origins.0.iter();
  let origins: Vec<Origin> = origins
    .map(|text| Origin::check(&what, text))
    .collect::<Result<_>>()?;
  if origins.is_empty() {
    return wrong(format!("{what}: it needs origins"));
  }
  if cors.credentials && origins.contains(&Origin::Any) {
    return wrong(format!(
      "{what}: with credentials, every website could read what its visitors see here. \
       Name the origins"
    ));
  }
  let mut methods = Vec::new();
  for name in &cors.methods {
    match name.parse::<Method>() {
      Ok(method) => methods.push(method),
      Err(_) => return wrong(format!("{what}: {name:?} is no method")),
    }
  }
  let headers = |names: &[String]| -> Result<Vec<HeaderName>> {
    let all = names.iter().map(|name| header(&what, name));
    all.collect()
  };
  Ok(Cors {
    origins,
    methods,
    headers: headers(&cors.headers)?,
    shows: headers(&cors.show_headers)?,
    credentials: cors.credentials,
    remember: Duration::from_secs(u64::from(cors.seconds)),
  })
}

/// Websites whose forms may do something here.
pub fn check_csrf(place: &str, csrf: &file::Csrf) -> Result<Vec<Origin>> {
  let what = format!("{place}: csrf");
  let trusted = csrf.trusted.iter();
  let trusted: Vec<Origin> = trusted
    .map(|text| Origin::check(&what, text))
    .collect::<Result<_>>()?;
  if trusted.contains(&Origin::Any) {
    return wrong(format!("{what}: if all are trusted, leave it out"));
  }
  Ok(trusted)
}

/// The headers that a page should have. An answer that has one already keeps its own.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityHeaders {
  pub always: Vec<(HeaderName, HeaderValue)>,
  /// Only over https, because browsers ignore it otherwise.
  pub https_only: Option<HeaderValue>,
}

pub fn check_security_headers(
  place: &str,
  headers: &file::SecurityHeaders,
) -> Result<SecurityHeaders> {
  let mut always = Vec::new();
  let texts = [
    ("x-content-type-options", Some("nosniff")),
    (
      "x-frame-options",
      Some(headers.frames.as_deref().unwrap_or("SAMEORIGIN")),
    ),
    (
      "referrer-policy",
      Some(
        headers
          .referrer
          .as_deref()
          .unwrap_or("strict-origin-when-cross-origin"),
      ),
    ),
    ("content-security-policy", headers.content.as_deref()),
    ("permissions-policy", headers.features.as_deref()),
  ];
  for (name, text) in texts {
    // An empty text leaves it out.
    let Some(text) = text.filter(|text| !text.is_empty()) else {
      continue;
    };
    let Ok(value) = HeaderValue::from_str(text) else {
      return wrong(format!("{place}: security_headers: {text:?} is no value"));
    };
    always.push((HeaderName::from_static(name), value));
  }
  let days = headers.https_only_days.unwrap_or(365);
  let text = format!("max-age={}", u64::from(days) * 24 * 60 * 60);
  Ok(SecurityHeaders {
    always,
    https_only: (days > 0)
      .then(|| HeaderValue::from_str(&text).ok())
      .flatten(),
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{Action, Config};

  fn config(rule: &str, more: &str) -> std::result::Result<Config, String> {
    let text = format!(
      "{more}\n[[virtual_servers]]\nname = \"a\"\nlisten = \"127.0.0.1:1\"\n\
       routes = [{{ path = \"/\", pool = \"p\", rules = [{rule}] }}]\n\
       [[pools]]\nname = \"p\"\nservers = [\"127.0.0.1:2\"]\n"
    );
    Config::parse(&text).map_err(|error| error.to_string())
  }

  fn refused(rule: &str, more: &str, because: &str) {
    let error = config(rule, more).expect_err(because);
    assert!(error.contains(because), "{error}");
  }

  const TOKENS: &str = "[[tokens]]\nname = \"t\"\nissuer = \"https://id.test\"\n";

  #[test]
  fn an_origin_is_only_itself_or_below() {
    let origin = |text: &str| Origin::check("x", text).expect("an origin");
    let below = origin("https://*.shop.test");
    assert!(below.is("https://a.shop.test") && below.is("https://a.b.shop.test"));
    for other in [
      "https://shop.test",
      "https://.shop.test",
      "http://a.shop.test",
      "https://evilshop.test",
      "https://a.shop.test.evil.test",
      "https://evil.test/.shop.test",
      "https://a.shop.test:444",
      "null",
    ] {
      assert!(!below.is(other), "{other}");
    }
    assert!(origin("https://Shop.test:8443").is("https://shop.test:8443"));
    for wrong in [
      "shop.test",
      "https://",
      "https://a/b",
      "ftp://a",
      "https://a*.b",
    ] {
      assert!(Origin::check("x", wrong).is_err(), "{wrong}");
    }
  }

  #[test]
  fn a_public_key_is_never_a_secret() {
    let good = format!("{TOKENS}audience = \"a\"\n");
    let config = config("{ token = \"t\" }", &good).expect("a config");
    let tokens = config.tokens.first().expect("tokens");
    assert!(tokens.algorithms.iter().all(|one| !one.is_shared()));
    refused("{ token = \"t\" }", TOKENS, "it needs audience");
    let shared = format!("{good}algorithms = [\"RS256\", \"HS256\"]\n");
    refused("{ token = \"t\" }", &shared, "needs a secret_file");
    let mixed = format!("{good}secret_file = \"s\"\nalgorithms = \"RS256\"\n");
    refused("{ token = \"t\" }", &mixed, "needs public keys");
    let none = format!("{good}algorithms = \"none\"\n");
    refused("{ token = \"t\" }", &none, "no algorithm \"none\"");
    refused("{ token = \"other\" }", &good, "no tokens named other");
  }

  #[test]
  fn secrets_never_travel_in_plain_text() {
    let plain = TOKENS.replace("https://id.test", "http://id.test");
    let plain = format!("{plain}audience = []\n");
    refused("{ token = \"t\" }", &plain, "with https");
    let local = plain.replace("id.test", "127.0.0.1:9");
    assert!(config("{ token = \"t\" }", &local).is_ok());
  }

  #[test]
  fn cors_with_cookies_needs_names() {
    refused(
      "{ cors = { origins = \"*\", credentials = true } }",
      "",
      "Name the origins",
    );
    assert!(config("{ cors = { origins = \"*\" } }", "").is_ok());
    refused("{ csrf = { trusted = [\"*\"] } }", "", "leave it out");
  }

  #[test]
  fn headers_can_be_left_out() {
    let rule = "{ security_headers = { frames = \"\", https_only_days = 0 } }";
    let config = config(rule, "").expect("a config");
    let server = config.virtual_servers.first().expect("one");
    let route = server.routes.first().expect("a route");
    let actions = &route.rules.first().expect("a rule").actions;
    let [Action::SecurityHeaders(headers)] = actions.as_slice() else {
      panic!("one action");
    };
    assert_eq!(headers.https_only, None);
    let names = headers.always.iter().map(|(name, _)| name.as_str());
    let names: Vec<&str> = names.collect();
    assert_eq!(names, ["x-content-type-options", "referrer-policy"]);
  }

  #[test]
  fn two_sign_ins_never_share_a_path_or_a_cookie() {
    let one = |name: &str, more: &str| {
      format!(
        "[[sign_ins]]\nname = \"{name}\"\nissuer = \"https://id.test\"\nclient_id = \"c\"\n{more}"
      )
    };
    let rule = "{ sign_in = \"a\" }";
    let both = one("a", "") + &one("b", "");
    refused(rule, &both, "the same path");
    let both = one("a", "") + &one("b", "path = \"/.b\"\n");
    refused(rule, &both, "the same cookie");
    let both = one("a", "") + &one("b", "path = \"/.b\"\ncookie = \"b\"\n");
    assert!(config(rule, &both).is_ok());
    let nobody = one("a", "scopes = [\"email\"]\n");
    refused(rule, &nobody, "without the scope openid");
    let state = one("a", "ask = { state = \"x\" }\n");
    refused(rule, &state, "it is ours");
  }

  #[test]
  fn credentials_have_one_kind() {
    let more = |text: &str| format!("[[credentials]]\nname = \"c\"\n{text}");
    let rule = "{ credentials = \"c\" }";
    assert!(config(rule, &more("value_file = \"f\"\n")).is_ok());
    refused(rule, &more(""), "it needs one of");
    refused(rule, &more("user = \"u\"\n"), "password_file");
    refused(
      rule,
      &more("value_file = \"f\"\nuser = \"u\"\npassword_file = \"p\"\n"),
      "it needs one of",
    );
    refused(rule, &more("token_url = \"https://x\"\n"), "client_id");
  }

  #[test]
  fn knows_when_periods_begin() {
    // 2024-02-29T23:59:59
    let at = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
    let now = at(1_709_251_199);
    assert_eq!(Period::Minute.around(now), (1_709_251_140, 1_709_251_200));
    assert_eq!(Period::Day.around(now), (1_709_164_800, 1_709_251_200));
    // 2024-02-01 and 2024-03-01
    assert_eq!(Period::Month.around(now), (1_706_745_600, 1_709_251_200));
    let next = Period::Month.around(at(1_709_251_200));
    assert_eq!(next, (1_709_251_200, 1_709_251_200 + 31 * DAY));
  }
}
