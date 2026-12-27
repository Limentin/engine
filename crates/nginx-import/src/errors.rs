//! `error_page`: another answer when something went wrong.

use crate::content::Servers;
use crate::import::{Import, Rule};
use crate::locations::{Fits, Site};
use crate::logic::Logic;
use crate::out::{Entries, Value, entry, table};
use crate::read::Directive;
use crate::rewrite::{At, Phase};
use crate::scope::{Scope, variables};

#[derive(Default)]
pub struct Errors {
  pub rules: Vec<Rule>,
  /// The route for files that aren't there.
  pub otherwise: Option<String>,
}

impl<'a> Import<'a> {
  /// The rules for the errors of a location. `servers` are the ones that answer there.
  pub fn error_pages(
    &mut self,
    site: &mut Site<'a>,
    index: usize,
    scope: &Scope<'a>,
    servers: Option<&Servers>,
  ) -> Errors {
    let mut errors = Errors::default();
    let intercepts = servers
      .and_then(|servers| scope.last(&format!("{}_intercept_errors", servers.talk.prefix())));
    self.notes.done_all(intercepts);
    let has_all = intercepts.is_some_and(|one| one.word(0) == "on");
    for one in scope.group(&["error_page"]) {
      match self.error_page(
        site,
        index,
        one,
        scope,
        servers.is_some() && !has_all,
        &mut errors,
      ) {
        Ok(()) => self.notes.done(one),
        Err(why) => self.notes.missing(one, &why),
      }
    }
    errors
  }

  fn error_page(
    &mut self,
    site: &mut Site<'a>,
    index: usize,
    one: &'a Directive,
    scope: &Scope<'a>,
    only_own: bool,
    errors: &mut Errors,
  ) -> Result<(), String> {
    let mut words: Vec<&str> = one.texts().collect();
    let to = words.pop().ok_or("it needs a page")?;
    let mut codes = Vec::new();
    // `=200` answers with this status, `=` with the one of the page.
    let mut status = None;
    for word in words {
      match word.strip_prefix('=') {
        Some("") => status = Some(0),
        Some(code) => status = Some(code.parse().map_err(|_| format!("{word} is no status"))?),
        None => codes.push(
          word
            .parse::<u16>()
            .map_err(|_| format!("{word} is no status"))?,
        ),
      }
    }
    let count = codes.len();
    codes.retain(|code| *code < 494 || *code > 499);
    if codes.len() < count {
      self.notes.different(
        one,
        "494 to 499 are statuses of NGINX alone, and don't happen here",
      );
    }
    if codes.is_empty() {
      return Ok(());
    }
    let is_files = servers_are_files(site, index);
    if to.starts_with('@') && codes.contains(&404) && is_files {
      // An old way to write `try_files`.
      let target = site
        .named(to)
        .ok_or_else(|| format!("there is no location {to}"))?;
      errors.otherwise = Some(site.name(target));
      codes.retain(|code| *code != 404);
      if codes.is_empty() {
        return Ok(());
      }
    }
    let mut when = Logic::one_number_of("status", &codes);
    if only_own {
      // NGINX leaves the answers of servers alone.
      when = when.and(Logic::test("server").not());
    }
    if to.contains("://") || to.starts_with("$scheme") {
      let status = status
        .filter(|code| [301, 302, 303, 307, 308].contains(code))
        .unwrap_or(302);
      let to = self.template(to, scope)?;
      let redirect = match status {
        302 => entry("redirect", to),
        _ => entry(
          "redirect",
          table(vec![entry("to", to), entry("status", status)]),
        ),
      };
      errors.rules.push(Rule::new(when, vec![redirect]));
      return Ok(());
    }
    if !variables(to).is_empty() {
      return Err("the page has one path here".to_owned());
    }
    let path = to.split('?').next().unwrap_or(to);
    let target = match to.starts_with('@') {
      true => site.named(to),
      false => site.find(path),
    };
    let target = target.ok_or_else(|| format!("there is no location for {to}"))?;
    for entries in self.page(site, target, to, status)? {
      errors
        .rules
        .push(Rule::new(when.clone().and(entries.when), entries.entries));
    }
    Ok(())
  }

  /// What a location answers for one path, as a rule about another answer.
  fn page(
    &mut self,
    site: &mut Site<'a>,
    target: usize,
    to: &str,
    status: Option<u16>,
  ) -> Result<Vec<Rule>, String> {
    let location = site
      .locations
      .get(target)
      .ok_or("there is no location for it")?;
    let mut scope = location.scope.clone();
    self.fix(&mut scope);
    let is_named = matches!(location.fits, Fits::Named(_));
    let level = scope.chain.last().copied().unwrap_or_default();
    let mut phase = Phase::default();
    self.phase(level, &Logic::Always, At::Location, &mut scope, &mut phase);
    if let Some(end) = phase.rules.iter().find(|rule| rule.is_end()) {
      // `location @busy { return 503 "later"; }`
      let entries = end
        .entries
        .iter()
        .cloned()
        .map(|(key, value)| match (key.as_str(), value) {
          ("answer", Value::Table(answer)) => (key, table(with_status(answer, status))),
          (_, value) => (key, value),
        });
      let entries: Entries = entries.collect();
      return match entries
        .iter()
        .any(|(key, _)| key == "go_to" || key == "refuse")
      {
        true => Err("an answer can't go on to another location".to_owned()),
        false => Ok(vec![Rule::always(entries)]),
      };
    }
    let has_servers = level.iter().any(|one| one.name.ends_with("_pass"));
    if has_servers {
      if status == Some(0) {
        self.hint(
          "`error_page … =` takes the status of the page. A rule with `fetch` keeps the one that \
           was there, or sets the one that it names.",
        );
      }
      let path = if is_named { "/" } else { to };
      let (servers, mut path) = self.servers_for(site, target, path)?;
      if is_named {
        path = "${path}${with_query}".to_owned();
      }
      let mut fetch = vec![entry("pool", servers.pool), entry("path", path)];
      if let Some(code) = status.filter(|code| *code > 0) {
        fetch.push(entry("status", code));
      }
      return Ok(vec![Rule::always(vec![entry("fetch", table(fetch))])]);
    }
    // A file. In a location with a name, `try_files` says which one.
    let path = match (is_named, scope.tries()) {
      (true, Some(tries)) => {
        self.notes.done(tries);
        tries.word(0)
      }
      (true, None) => return Err("this location has nothing that could be the page".to_owned()),
      _ => to,
    };
    let place = self.place_of(site, target, &scope)?;
    let inside = path.strip_prefix(place.prefix.as_str()).unwrap_or(path);
    let file = match inside.is_empty() {
      true => place.folder.clone(),
      false => format!(
        "{}/{}",
        place.folder.trim_end_matches('/'),
        inside.trim_start_matches('/')
      ),
    };
    let answer = self.one_file(&file, &scope, status.unwrap_or(0))?;
    Ok(vec![Rule::always(answer)])
  }
}

fn with_status(answer: Entries, status: Option<u16>) -> Entries {
  let Some(status) = status.filter(|code| *code > 0) else {
    return answer;
  };
  let mut changed = vec![entry("status", status)];
  changed.extend(answer.into_iter().filter(|(key, _)| key != "status"));
  changed
}

/// Whether a location sends files, because nothing else is written there.
fn servers_are_files(site: &Site, index: usize) -> bool {
  let location = site.locations.get(index);
  let level = location
    .and_then(|one| one.scope.chain.last().copied())
    .unwrap_or_default();
  !level
    .iter()
    .any(|one| one.name.ends_with("_pass") || one.name == "return")
}

#[cfg(test)]
mod tests {
  use crate::testing::server;

  #[test]
  fn only_own_errors_get_the_page_unless_all_are_wanted() {
    server(
      "error_page 404 /404.html; error_page 502 = @down;
       location /a { proxy_pass http://127.0.0.1:81; }
       location /b { proxy_intercept_errors on; proxy_pass http://127.0.0.1:81; }
       location = /404.html { root /srv/errors; internal; }
       location @down { return 503 later; }",
    )
    .has(
      "{ when = \"status == 404 && !server\", answer = { file = \"/srv/errors/404.html\", content_type = \"text/html\" } },
       { when = \"status == 502 && !server\", answer = { status = 503, text = \"later\", content_type = \"text/plain\" } },",
    )
    .has("{ when = \"status == 404\", answer = { file = \"/srv/errors/404.html\", content_type = \"text/html\" } },")
    .is_all();
  }

  #[test]
  fn a_page_can_come_from_a_server_or_be_somewhere_else() {
    server(
      "proxy_intercept_errors on;
       location /a { error_page 403 /denied; error_page 500 =301 https://b.test/; proxy_pass http://127.0.0.1:81; }
       location /b { root /srv; error_page 404 = @back; }
       location /denied { proxy_pass http://127.0.0.1:83; }
       location @back { proxy_pass http://127.0.0.1:82; }",
    )
    .has("{ when = \"status == 403\", fetch = { pool = \"127-0-0-1-83\", path = \"/denied\" } },")
    .has("{ when = \"status == 500\", redirect = { to = \"https://b.test/\", status = 301 } },")
    .has("files = { folder = \"/srv\", charset = \"\", otherwise = \"back\" }")
    .is_all();
    server("location / { error_page 404 /gone.html; root /srv; }")
      .says("there is no file /srv/gone.html");
  }
}
