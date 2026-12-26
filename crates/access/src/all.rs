use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use limentin_base::Name;
use limentin_config::{Action, Config, CredentialKind, Rule, VirtualServer};

use serde::{Deserialize, Serialize};

use crate::sessions::SessionNews;
use crate::{AnyWeb, ApiKeys, Credentials, SignIn, TokenCheck, read_secret};

/// How often something let requests in, or didn't.
#[derive(Debug, Default)]
pub struct Counts {
  pub good: AtomicU64,
  pub refused: AtomicU64,
  pub unable: AtomicU64,
}

impl Counts {
  pub fn add(count: &AtomicU64) {
    count.fetch_add(1, Ordering::Relaxed);
  }
}

/// What gateways that work together tell each other about who may come in.
#[derive(Clone, Deserialize, Serialize)]
pub enum News {
  /// How far a gateway is with a quota.
  Quota {
    keys: String,
    holder: String,
    start: u64,
    whose: String,
    count: u64,
  },
  Session(String, SessionNews),
  /// It was used, and is good only once.
  Proof(String, String),
}

pub type Part<T> = limentin_base::Part<T, Counts>;

/// Everything of a config that decides who may come in, or gets the gateway in elsewhere.
#[derive(Default)]
pub struct Access {
  pub tokens: HashMap<Name, Part<TokenCheck>>,
  pub sign_ins: HashMap<Name, Part<SignIn>>,
  pub api_keys: HashMap<Name, Part<ApiKeys>>,
  pub credentials: HashMap<Name, Part<Credentials>>,
  /// The secrets of signed links.
  links: HashMap<PathBuf, Part<String>>,
  /// The sign-ins that the rules of a virtual server use.
  used: HashMap<Name, Vec<Name>>,
}

fn actions(server: &VirtualServer) -> impl Iterator<Item = &Action> {
  let routes = server.routes.iter().flat_map(|route| &route.rules);
  let rules = server.rules.iter().chain(routes);
  rules.flat_map(|rule: &Rule| &rule.actions)
}

impl Access {
  /// Reads files. `web` makes a way to servers whose certificates the authorities in a file sign,
  /// or those that the system trusts. `seal` is for what browsers keep.
  ///
  /// # Errors
  /// When a file can't be used.
  pub fn load(
    config: &Config,
    before: Option<&Self>,
    seal: Option<[u8; 32]>,
    web: impl Fn(Option<&PathBuf>) -> Result<AnyWeb, String>,
  ) -> Result<Self, String> {
    let empty = Self::default();
    let before = before.unwrap_or(&empty);
    let mut all = Self::default();
    for one in &config.tokens {
      let trusted = one.issuer.authorities.as_ref();
      let part = Part::load(
        before.tokens.get(&one.name),
        |known| known.config == *one,
        TokenCheck::file(one).into_iter().chain(trusted),
        |before| TokenCheck::new(one.clone(), web(trusted)?, before),
      )?;
      all.tokens.insert(one.name.clone(), part);
    }
    for one in &config.sign_ins {
      let trusted = one.issuer.authorities.as_ref();
      let part = Part::load(
        before.sign_ins.get(&one.name),
        |known| known.config == *one,
        one.client_secret_file.iter().chain(trusted),
        |before| SignIn::new(one.clone(), web(trusted)?, seal, before),
      )?;
      all.sign_ins.insert(one.name.clone(), part);
    }
    for one in &config.api_keys {
      let part = Part::load(
        before.api_keys.get(&one.name),
        |known| known.config == *one,
        [&one.file],
        |before| ApiKeys::load(one.clone(), before),
      )?;
      all.api_keys.insert(one.name.clone(), part);
    }
    for one in &config.credentials {
      let trusted = match &one.kind {
        CredentialKind::Token { authorities, .. } => authorities.as_ref(),
        _ => None,
      };
      let part = Part::load(
        before.credentials.get(&one.name),
        |known| known.config == *one,
        [Credentials::file(one)].into_iter().chain(trusted),
        |_| Credentials::load(one.clone(), web(trusted)?),
      )?;
      all.credentials.insert(one.name.clone(), part);
    }
    for server in &config.virtual_servers {
      let mut used = Vec::new();
      for action in actions(server) {
        match action {
          Action::SignIn(name, _) if !used.contains(name) => used.push(name.clone()),
          Action::SignedLink(link) => {
            let file = &link.secret_file;
            let known = before.links.get(file);
            let part = Part::load(known, |_| true, [file], |_| read_secret(file))?;
            all.links.insert(file.clone(), part);
          }
          _ => {}
        }
      }
      all.used.insert(server.name.clone(), used);
    }
    Ok(all)
  }

  #[must_use]
  pub fn have_new_files(&self) -> bool {
    self.tokens.values().any(Part::has_new_files)
      || self.sign_ins.values().any(Part::has_new_files)
      || self.api_keys.values().any(Part::has_new_files)
      || self.credentials.values().any(Part::has_new_files)
      || self.links.values().any(Part::has_new_files)
  }

  /// What the other gateways don't know yet, or everything. `me` is the name of this one.
  #[must_use]
  pub fn news(&self, me: &Name, everything: bool) -> Vec<News> {
    let mut news = Vec::new();
    for (name, part) in &self.api_keys {
      let all = part.it.news(me, everything).into_iter();
      news.extend(all.map(|(holder, start, whose, count)| News::Quota {
        keys: name.to_string(),
        holder,
        start,
        whose: whose.to_string(),
        count,
      }));
    }
    for (name, part) in &self.sign_ins {
      let all = part.it.sessions().news(everything).into_iter();
      news.extend(all.map(|one| News::Session(name.to_string(), one)));
    }
    if !everything {
      for (name, part) in &self.tokens {
        let all = part.it.seen().news().into_iter();
        news.extend(all.map(|proof| News::Proof(name.to_string(), proof)));
      }
    }
    news
  }

  /// Hears from another gateway. What it doesn't know is left out, because the other one may have
  /// another config for a moment.
  pub fn hear(&self, me: &Name, news: News) {
    let named = |name: &str| Name::try_from(name).ok();
    match news {
      News::Quota {
        keys,
        holder,
        start,
        whose,
        count,
      } => {
        let part = named(&keys).and_then(|name| self.api_keys.get(&name));
        if let (Some(part), Some(whose)) = (part, named(&whose)) {
          part.it.hear(me, (holder, start, whose, count));
        }
      }
      News::Session(name, one) => {
        if let Some(part) = named(&name).and_then(|name| self.sign_ins.get(&name)) {
          part.it.sessions().hear(one);
        }
      }
      News::Proof(name, proof) => {
        if let Some(part) = named(&name).and_then(|name| self.tokens.get(&name)) {
          part.it.seen().hear(proof);
        }
      }
    }
  }

  #[must_use]
  pub fn link_secret(&self, file: &Path) -> Option<&str> {
    self.links.get(file).map(|part| part.it.as_str())
  }

  /// The sign-ins of a virtual server.
  pub fn of_server(&self, server: &Name) -> impl Iterator<Item = &Part<SignIn>> {
    let used = self.used.get(server).into_iter().flatten();
    used.filter_map(|name| self.sign_ins.get(name))
  }

  /// Writes down how much of the quotas is used up. Returns what went wrong.
  #[must_use]
  pub fn save(&self) -> Vec<String> {
    let all = self.api_keys.values();
    all.filter_map(|part| part.it.save().err()).collect()
  }

  /// The counts of each part, with its kind and name.
  #[must_use]
  pub fn counts(&self) -> Vec<(&'static str, &str, &Counts)> {
    fn of<'a, T>(
      kind: &'static str,
      all: &'a HashMap<Name, Part<T>>,
    ) -> impl Iterator<Item = (&'static str, &'a str, &'a Counts)> {
      let all = all.iter();
      all.map(move |(name, part)| (kind, name.as_str(), &*part.counts))
    }
    let tokens = of("tokens", &self.tokens);
    let all = tokens.chain(of("sign_ins", &self.sign_ins));
    let mut all: Vec<_> = all.chain(of("api_keys", &self.api_keys)).collect();
    all.sort_unstable_by_key(|(kind, name, _)| (*kind, *name));
    all
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use super::*;
  use crate::provider::tests::Pretend;

  #[test]
  fn only_what_changed_is_made_again() {
    let folder = std::env::temp_dir().join(format!("limentin-access-all-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    let file = |name: &str| folder.join(name).display().to_string();
    let write = |name: &str, text: &str| std::fs::write(file(name), text).expect("a file");
    let secret = "a secret that is long enough for it";
    write("token", secret);
    write("link", "abc");
    let config = |leeway: u32| {
      let text = format!(
        r#"
        [[virtual_servers]]
        name = "web"
        listen = "127.0.0.1:18473"
        routes = [{{ path = "/", pool = "app", rules = [
          {{ token = "api" }},
          {{ signed_link = {{ secret_file = "{link}" }} }},
          {{ sign_in = "staff" }},
        ] }}]
        [[pools]]
        name = "app"
        servers = ["127.0.0.1:18474"]
        [[tokens]]
        name = "api"
        issuer = "https://id.test"
        audience = []
        secret_file = "{token}"
        leeway_seconds = {leeway}
        [[sign_ins]]
        name = "staff"
        issuer = "https://id.test"
        client_id = "x"
        "#,
        link = file("link"),
        token = file("token"),
      );
      Config::parse(&text).expect("a config")
    };
    let web = |_: Option<&PathBuf>| Ok::<AnyWeb, _>(Arc::new(Pretend::default()));
    let first = Access::load(&config(5), None, None, web).expect("access");
    let staff = "staff".try_into().expect("a name");
    let server = "web".try_into().expect("a name");
    assert_eq!(first.of_server(&server).count(), 1);
    assert!(!first.have_new_files());
    let api = |all: &Access| Arc::clone(&all.tokens.values().next().expect("one").it);
    let same = Access::load(&config(5), Some(&first), None, web).expect("access");
    assert!(Arc::ptr_eq(&api(&first), &api(&same)));
    let other = Access::load(&config(6), Some(&first), None, web).expect("access");
    assert!(!Arc::ptr_eq(&api(&first), &api(&other)));
    let sign_in = |all: &Access| Arc::clone(&all.sign_ins.get(&staff).expect("one").it);
    assert!(Arc::ptr_eq(&sign_in(&first), &sign_in(&other)));
    write("link", "abcd");
    assert!(first.have_new_files());
    let newer = Access::load(&config(5), Some(&first), None, web).expect("access");
    assert_eq!(newer.link_secret(Path::new(&file("link"))), Some("abcd"));
    let _ = std::fs::remove_dir_all(folder);
  }
}
