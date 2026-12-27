//! `rewrite`, `return`, `if`, `set` and `break`, which run one after the other like our rules.

use crate::import::{Import, Rule};
use crate::logic::{Logic, quote};
use crate::out::{Entries, entry, table};
use crate::read::Directive;
use crate::scope::{Assigned, Brackets, Scope, uses_brackets, variables};
use crate::words::{Pattern, plain_in_regex, regex};

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum At {
  Server,
  Location,
}

/// What these directives become.
#[derive(Default)]
pub struct Phase<'a> {
  pub rules: Vec<Rule>,
  /// What happens to a request for a file that isn't there.
  pub without_file: Option<NoFile<'a>>,
  /// The rest of what is written in an `if`, and when it counts.
  pub inside: Vec<(Logic, &'a Directive)>,
  /// Requests that a `break` has taken out.
  skipped: Option<Logic>,
  /// `rewrite … break`, once they can't stand among the others: of several, only the first that
  /// fits counts, and what one makes of a path would also fit another.
  pub breaks: Vec<Break<'a>>,
}

/// `rewrite … break`
pub struct Break<'a> {
  pub from: &'a Directive,
  pub rule: Rule,
}

/// `if (!-f $request_filename) { … }`
#[derive(Clone, Copy)]
pub struct NoFile<'a> {
  pub inner: &'a [Directive],
  /// `!-e` is about folders too, and `!-f` isn't.
  pub is_folder_enough: bool,
}

/// What `if` asks.
enum Test {
  Logic(Logic, Vec<String>),
  /// Whether the wanted file isn't there, and whether a folder would do.
  NoFile(bool),
}

impl<'a> Import<'a> {
  pub fn phase(
    &mut self,
    level: &'a [Directive],
    hold: &Logic,
    at: At,
    scope: &mut Scope<'a>,
    phase: &mut Phase<'a>,
  ) {
    self.steps(level, hold, at, scope, phase);
    if phase.rules.last().is_some_and(Rule::is_end) {
      phase.breaks.clear();
    }
    if !collide(&phase.breaks) {
      // All others ask about the path from before, so these come last.
      phase
        .rules
        .extend(phase.breaks.drain(..).map(|one| one.rule));
    }
  }

  fn steps(
    &mut self,
    level: &'a [Directive],
    hold: &Logic,
    at: At,
    scope: &mut Scope<'a>,
    phase: &mut Phase<'a>,
  ) {
    let outer = hold;
    for one in level {
      let hold = match &phase.skipped {
        Some(skipped) => outer.clone().and(skipped.clone().not()),
        None => outer.clone(),
      };
      let is_ours = ["rewrite", "return", "if", "set", "break"].contains(&one.name.as_str());
      if is_ours && (hold == Logic::Never || phase.rules.last().is_some_and(Rule::is_end)) {
        self.notes.not_needed(one, "no request gets here");
        continue;
      }
      let done = match one.name.as_str() {
        "set" => self.set(one, hold, scope),
        "break" => {
          phase.skip(outer.clone());
          Ok(())
        }
        "return" => self
          .give(one, &hold, scope)
          .map(|rules| phase.rules.extend(rules)),
        "rewrite" => self.rewrite(one, at, scope).map(|(test, entries)| {
          let rule = Rule::new(hold.and(test.clone()), entries);
          let is_change = rule.entries.iter().any(|(key, _)| key == "rewrite");
          let about_path = |one: &Assigned| {
            let mut changes = one.changes.iter().filter_map(|(when, _)| when.when());
            changes.any(|when| when.contains("path"))
          };
          if is_change && scope.set.values().any(about_path) {
            let how = "what `set` did because of the path is worked out again with the new one";
            self.notes.different(one, how);
          }
          if is_change && at == At::Location {
            phase.skip(outer.clone().and(test));
            phase.breaks.push(Break { from: one, rule });
          } else {
            phase.rules.push(rule);
          }
        }),
        "if" => self.look(one, &hold, at, scope, phase),
        _ => continue,
      };
      match done {
        Ok(()) => self.notes.done(one),
        Err(why) => self.notes.missing(one, &why),
      }
    }
  }

  fn set(&mut self, one: &Directive, hold: Logic, scope: &mut Scope<'a>) -> Result<(), String> {
    let name = one.word(0).trim_start_matches('$').to_owned();
    let mut value = one.word(1).to_owned();
    let before = scope.set.get(&name).cloned();
    if variables(&value).contains(&name) {
      // `set $a "$a-more"` adds something to each value that it can have.
      let before = before.ok_or_else(|| format!("${name} has no value before"))?;
      let longer = |old: &str| {
        let value = value.replace(&format!("${{{name}}}"), old);
        value.replace(&format!("${name}"), old)
      };
      let cases = std::iter::once((Logic::Always, before.first.clone()));
      let cases = cases.chain(before.changes.iter().cloned());
      let cases = cases.map(|(when, old)| (when.and(hold.clone()), longer(&old)));
      let changes = before
        .changes
        .iter()
        .cloned()
        .chain(cases.collect::<Vec<_>>());
      let first = before.first.clone();
      let changes = changes.collect();
      scope.set.insert(name, Assigned { first, changes });
      return Ok(());
    }
    if scope.brackets.is_some()
      && variables(&value)
        .iter()
        .any(|name| name.parse::<u8>().is_ok())
    {
      // It is needed after the condition that found it, where `$1` may be something else.
      return Err("what brackets have found can't be kept in a variable".to_owned());
    }
    if let Some(only) = value.strip_prefix('$').map(str::to_owned)
      && let Some(known) = scope.set.get(&only)
      && known.changes.is_empty()
    {
      value = known.first.clone();
    }
    if hold == Logic::Always {
      let assigned = Assigned {
        first: value,
        changes: Vec::new(),
      };
      scope.set.insert(name, assigned);
      return Ok(());
    }
    let mut assigned = before.unwrap_or(Assigned {
      first: String::new(),
      changes: Vec::new(),
    });
    assigned.changes.push((hold, value));
    scope.set.insert(name, assigned);
    Ok(())
  }

  /// `return`
  fn give(
    &mut self,
    one: &Directive,
    hold: &Logic,
    scope: &Scope<'a>,
  ) -> Result<Vec<Rule>, String> {
    let (code, text) = match one.word(0).parse::<u16>() {
      Ok(code) => (code, one.words.get(1).map(|word| word.text.as_str())),
      Err(_) => (302, Some(one.word(0))),
    };
    if code == 444 {
      return Ok(vec![Rule::new(hold.clone(), vec![entry("refuse", true)])]);
    }
    let Some(text) = text else {
      let answer = table(vec![entry("status", code)]);
      return Ok(vec![Rule::new(hold.clone(), vec![entry("answer", answer)])]);
    };
    let is_redirect = [301, 302, 303, 307, 308].contains(&code);
    let kind = self.type_of_answers(scope);
    let mut rules = Vec::new();
    // The last case that holds counts, and here the first rule does.
    for (when, value) in self.cases(text, scope)?.into_iter().rev() {
      let when = scope.bind(hold.clone().and(when), &value);
      let entries = if is_redirect {
        redirect(value, code)
      } else {
        let answer = vec![
          entry("status", code),
          entry("text", value),
          entry("content_type", kind.as_str()),
        ];
        vec![entry("answer", table(answer))]
      };
      rules.push(Rule::new(when, entries));
    }
    Ok(rules)
  }

  /// What `return` says about its text.
  fn type_of_answers(&mut self, scope: &Scope<'a>) -> String {
    let kind = scope.last("default_type");
    self.notes.done_all(kind);
    kind.map_or("text/plain", |one| one.word(0)).to_owned()
  }

  /// When it counts, and what it does.
  fn rewrite(
    &mut self,
    one: &Directive,
    at: At,
    scope: &Scope<'a>,
  ) -> Result<(Logic, Entries), String> {
    let pattern = Pattern::new(one.word(0), false)?;
    let mut test = pattern.test("path");
    let names = pattern.names;
    let mut inner = scope.clone();
    inner.brackets = Some(Brackets { names, test: None });
    let to = one.word(1);
    let (to, drops_query) = match to.strip_suffix('?') {
      Some(to) => (to, true),
      None => (to, false),
    };
    let has_query = to.contains('?');
    let mut ours = self.template(to, &inner)?;
    let fits_all = [
      "^", ".", ".*", "^.*", "^.*$", "^(.*)$", "^/(.*)$", "^/.*$", "/", "^/", "^(.+)$",
    ];
    if fits_all.contains(&one.word(0)) {
      if one.word(0) == "^(.*)$" || one.word(0) == "^(.+)$" {
        ours = ours.replace("${1}", "${path}");
      }
      if !uses_brackets(&ours) {
        test = Logic::Always;
      }
    }
    let flag = one.word(2);
    let is_address = ["http://", "https://", "$scheme"]
      .iter()
      .any(|start| to.starts_with(start));
    if is_address || flag == "redirect" || flag == "permanent" {
      match (drops_query, has_query) {
        (true, _) => {}
        (false, true) => ours.push_str("${and_query}"),
        (false, false) => ours.push_str("${with_query}"),
      }
      let code = if flag == "permanent" { 301 } else { 302 };
      return Ok((test, redirect(ours, code)));
    }
    match (drops_query, has_query) {
      (false, true) => ours.push_str("${and_query}"),
      (true, false) => ours.push('?'),
      _ => {}
    }
    if !ours.starts_with(['/', '$']) {
      ours.insert(0, '/');
    }
    // After `last` and `break`, no other `rewrite` counts, and the path decides about the location.
    let is_end = match at {
      At::Server => !flag.is_empty(),
      At::Location => flag != "break",
    };
    let key = if is_end { "go_to" } else { "rewrite" };
    Ok((test, vec![entry(key, ours)]))
  }

  fn look(
    &mut self,
    one: &'a Directive,
    hold: &Logic,
    at: At,
    scope: &mut Scope<'a>,
    phase: &mut Phase<'a>,
  ) -> Result<(), String> {
    let (logic, names) = match self.test(one, scope)? {
      Test::Logic(logic, names) => (logic, names),
      Test::NoFile(is_folder_enough) if hold == &Logic::Always && phase.without_file.is_none() => {
        phase.without_file = Some(NoFile {
          inner: one.inner(),
          is_folder_enough,
        });
        return Ok(());
      }
      Test::NoFile(_) => return Err("a second look at the file can't be written here".to_owned()),
    };
    let hold = hold.clone().and(logic);
    let before = scope.brackets.clone();
    if !names.is_empty() {
      scope.brackets = Some(Brackets { names, test: None });
    }
    let ours = ["rewrite", "return", "if", "set", "break"];
    let mut inner = Phase::default();
    self.steps(one.inner(), &hold, at, scope, &mut inner);
    scope.brackets = before;
    phase.rules.extend(inner.rules);
    phase.breaks.extend(inner.breaks);
    if let Some(skipped) = inner.skipped {
      phase.skip(skipped);
    }
    for other in one
      .inner()
      .iter()
      .filter(|other| !ours.contains(&other.name.as_str()))
    {
      phase.inside.push((hold.clone(), other));
    }
    phase.inside.extend(inner.inside);
    Ok(())
  }

  fn test(&mut self, one: &Directive, scope: &Scope<'a>) -> Result<Test, String> {
    let mut words: Vec<&str> = one.texts().collect();
    // The brackets may stand alone, as in `if ($a = "")`.
    match words.first_mut() {
      Some(first) if *first == "(" => drop(words.remove(0)),
      Some(first) => *first = first.strip_prefix('(').unwrap_or(first),
      None => {}
    }
    match words.last_mut() {
      Some(last) if *last == ")" => drop(words.pop()),
      Some(last) => *last = last.strip_suffix(')').unwrap_or(last),
      None => {}
    }
    let logic = |logic: Logic| Ok(Test::Logic(logic, Vec::new()));
    let name = |text: &str| -> Result<String, String> {
      let name = text
        .strip_prefix('$')
        .map(|name| name.trim_matches(['{', '}']).to_owned());
      let is_name = |name: &String| name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
      let only = "a condition can only ask about one variable";
      name.filter(is_name).ok_or_else(|| only.to_owned())
    };
    match words.as_slice() {
      ["!-e", "$request_filename"] => Ok(Test::NoFile(true)),
      ["!-f", "$request_filename"] => Ok(Test::NoFile(false)),
      [sign, _] if sign.trim_start_matches('!').starts_with('-') => Err(
        "a condition can't look whether a file is there, except for !-e and !-f with \
         $request_filename. A table with a file, or the config API, can switch something on and off"
          .to_owned(),
      ),
      ["$invalid_referer"] => logic(self.invalid_referer(scope)?),
      [variable] => logic(self.holds(&name(variable)?, scope)?),
      [variable, sign, value] => {
        let name = name(variable)?;
        let is_not = sign.starts_with('!');
        let turn = |logic: Logic| if is_not { logic.not() } else { logic };
        match *sign {
          "=" | "!=" => {
            if !variables(value).is_empty() {
              return Err("a condition can't compare two variables".to_owned());
            }
            logic(turn(self.equals(&name, value, scope)?))
          }
          "~" | "!~" | "~*" | "!~*" => {
            let ignore_case = sign.ends_with('*');
            let (found, names) = self.matches(&name, value, ignore_case, scope)?;
            let names = if is_not { Vec::new() } else { names };
            Ok(Test::Logic(turn(found), names))
          }
          other => Err(format!("{other:?} compares nothing")),
        }
      }
      _ => Err("this condition has an unknown form".to_owned()),
    }
  }

  /// When a page of somebody else has the link.
  fn invalid_referer(&mut self, scope: &Scope<'a>) -> Result<Logic, String> {
    let one = scope
      .last("valid_referers")
      .ok_or("valid_referers is missing")?;
    let mut hosts = Vec::new();
    let mut logic = Logic::Always;
    let has_blocked = one.texts().any(|word| word == "blocked");
    for word in one.texts() {
      match word {
        // Without a scheme, there is no address either.
        "none" if has_blocked => {}
        "none" => logic = logic.and(Logic::test("header.referer")),
        "blocked" => logic = logic.and(Logic::test("header.referer ~ '(?i)^https?://'")),
        "server_names" => {
          let names = scope.last("server_name");
          hosts.extend(
            names
              .into_iter()
              .flat_map(Directive::texts)
              .map(referer_host),
          );
        }
        _ if word.starts_with('~') => {
          let (pattern, _) = regex(word.trim_start_matches('~'), true)?;
          let is_it = Logic::Test(format!("header.referer ~ {}", quote(&pattern)));
          logic = logic.and(is_it.not());
        }
        host => hosts.push(referer_host(host)),
      }
    }
    if !hosts.is_empty() {
      let pattern = format!("(?i)^https?://({})(:[0-9]+)?(/|$)", hosts.join("|"));
      let is_it = Logic::Test(format!("header.referer ~ {}", quote(&pattern)));
      logic = logic.and(is_it.not());
    }
    self.notes.done(one);
    Ok(logic)
  }
}

/// Whether what one of them makes of a path could fit one that comes later.
fn collide(breaks: &[Break]) -> bool {
  breaks.iter().enumerate().any(|(at, one)| {
    let new = one
      .from
      .word(1)
      .split(['$', '?'])
      .next()
      .unwrap_or_default();
    let mut later = breaks.iter().skip(at + 1);
    later.any(|other| {
      let Some(start) = other.from.word(0).strip_prefix('^') else {
        return true;
      };
      let end =
        start.find(|letter: char| !(letter.is_ascii_alphanumeric() || "/-_".contains(letter)));
      let start = start.split_at(end.unwrap_or(start.len())).0;
      // The last letter may be one that `?` or `*` makes needless.
      let start = start.split_at(start.len().saturating_sub(1)).0;
      new.starts_with(start) || start.starts_with(new)
    })
  })
}

impl Phase<'_> {
  /// Whether some requests get another path here.
  pub fn has_new_path(&self) -> bool {
    let is_new = |rule: &Rule| rule.entries.iter().any(|(key, _)| key == "rewrite");
    !self.breaks.is_empty() || self.rules.iter().any(is_new)
  }

  /// For these requests, nothing of what follows counts.
  fn skip(&mut self, when: Logic) {
    self.skipped = Some(match self.skipped.take() {
      Some(skipped) => skipped.or(when),
      None => when,
    });
  }
}

fn referer_host(host: &str) -> String {
  let host = host.trim_end_matches('/');
  if let Some(end) = host.strip_prefix("*.") {
    format!("([^/]+[.]){}", plain_in_regex(end))
  } else if let Some(end) = host.strip_prefix('.') {
    format!("([^/]+[.])?{}", plain_in_regex(end))
  } else if let Some(start) = host.strip_suffix(".*") {
    format!("{}[.][^/:]+", plain_in_regex(start))
  } else {
    plain_in_regex(host)
  }
}

fn redirect(to: String, code: u16) -> Entries {
  if code == 302 {
    return vec![entry("redirect", to)];
  }
  vec![entry(
    "redirect",
    table(vec![entry("to", to), entry("status", code)]),
  )]
}

#[cfg(test)]
mod tests {
  use crate::testing::{http, server};

  const TO: &str = "proxy_set_header Host $host; proxy_pass http://127.0.0.1:81;";

  #[test]
  fn return_answers_or_sends_on() {
    server(
      "location /a { return 301 https://b.test$request_uri; }
       location /b { return 200 \"hi $remote_addr\\n\"; }
       location /c { return 444; }
       location /d { return http://c.test; }",
    )
    .has("rules = [{ redirect = { to = \"https://b.test${sent_target}\", status = 301 } }]")
    .has(
      "rules = [{ answer = { status = 200, text = \"hi ${client}\\n\", content_type = \"text/plain\" } }]",
    )
    .has("rules = [{ refuse = true }]")
    .has("rules = [{ redirect = \"http://c.test\" }]")
    .is_all();
  }

  #[test]
  fn rewrites_of_a_server_go_on_and_look_for_a_route() {
    server(
      "rewrite ^/old/(.*)$ /new/$1 permanent;
       rewrite ^/one$ /two last;
       rewrite ^/three /four?x=1;
       rewrite ^/(?<lang>en|de)/(.*)$ /$2?lang=$lang?;",
    )
    .has(
      "rules = [
        { when = \"path ~ '^/old/(.*)$'\", redirect = { to = \"/new/${1}${with_query}\", status = 301 } },
        { when = \"path ~ '^/one$'\", go_to = \"/two\" },
        { when = \"path ~ '^/three'\", rewrite = \"/four?x=1${and_query}\" },
        { when = \"path ~ '^/(?<lang>en|de)/(.*)$'\", rewrite = \"/${2}?lang=${1}\" },
      ]",
    )
    .is_all();
  }

  #[test]
  fn after_break_no_other_rewrite_counts() {
    server(&format!(
      "location / {{ rewrite ^/a/(.*)$ /x/$1 break; rewrite ^/c /d; {TO} }}"
    ))
    .has(
      "rules = [
        { when = \"path !~ '^/a/(.*)$' && path ~ '^/c'\", go_to = \"/d\" },
        { when = \"path ~ '^/a/(.*)$'\", rewrite = \"/x/${1}\" },
      ]",
    )
    .is_all();
    server(&format!(
      "location / {{ if ($uri ~ ^/a) {{ break; }} rewrite ^ /b break; {TO} }}"
    ))
    .has("{ when = \"path !~ '^/a'\", rewrite = \"/b\" }")
    .is_all();
  }

  #[test]
  fn a_path_made_by_one_break_is_no_reason_for_the_next() {
    let two = "rewrite ^/a/(.*)$ /$1 break; rewrite ^/b/(.*)$ /$1 break;";
    server(&format!("location / {{ {two} {TO} }}"))
      .has(
        "{ when = \"path ~ '^/a/(.*)$'\", rewrite = \"/${1}\", last = true },
         { when = \"path !~ '^/a/(.*)$' && path ~ '^/b/(.*)$'\", rewrite = \"/${1}\", last = true },",
      )
      .is_all();
    // The header needs the new path. So the rules can't end before it.
    server(&format!(
      "location / {{ {two} proxy_set_header X-Path $uri; {TO} }}"
    ))
    .says("a `rewrite` after it may fit the new path too");
  }

  #[test]
  fn a_look_ahead_becomes_a_condition() {
    server(&format!("location / {{ rewrite ^/(?!index|status) /index.php$request_uri; {TO} }}"))
      .has(
        "{ when = \"path !~ '^/(?:index|status)' && path ~ '^/'\", go_to = \"/index.php${sent_target}\" }",
      )
      .is_all();
  }

  #[test]
  fn if_becomes_the_condition_of_what_is_in_it() {
    server(&format!(
      "location / {{
         if ($request_method !~ ^(GET|HEAD)$) {{ return 405; }}
         if ($http_user_agent ~* \"bot\") {{ return 403 no; }}
         if ($args = \"x=1\") {{ rewrite ^ /x? last; }}
         if ($cookie_a) {{ return 302 /b; }}
         if ( $http_x = \"\" ) {{ return 401; }}
         {TO}
       }}"
    ))
    .has("{ when = \"method !~ '^(GET|HEAD)$'\", answer = { status = 405 } },")
    .has("{ when = \"header.user-agent ~ '(?i)bot'\", answer = { status = 403,")
    .has("{ when = \"query == 'x=1'\", go_to = \"/x?\" },")
    .has("{ when = \"cookie.a && cookie.a != '0'\", redirect = \"/b\" },")
    .has("{ when = \"!header.x\", answer = { status = 401 } },")
    .is_all();
    server("location / { if (-f /srv/closed) { return 503; } return 204; }")
      .says("a condition can't look whether a file is there");
  }

  #[test]
  fn values_of_set_are_known_where_they_are_used() {
    server(&format!(
      "set $a 1;
       set $mode live;
       if ($http_x_mode = test) {{ set $mode test; }}
       if ($http_x) {{ set $a \"${{a}}2\"; }}
       location / {{ proxy_set_header X-Mode $mode; proxy_set_header X-A $a; {TO} }}
       location /only {{ if ($mode = test) {{ return 404; }} return 204; }}"
    ))
    .has("X-Mode = \"live\" } } },")
    .has("{ when = \"header.x-mode == 'test'\", headers = { set = { X-Mode = \"test\" } } },")
    .has("{ headers = { set = { X-A = \"1\" } } },")
    .has("{ when = \"header.x && header.x != '0'\", headers = { set = { X-A = \"12\" } } },")
    .has("{ when = \"header.x-mode == 'test'\", answer = { status = 404 } },")
    .is_all();
  }

  #[test]
  fn links_from_other_sites_are_known() {
    http(&format!(
      "server {{ server_name a.test; location / {{
         valid_referers none blocked server_names *.b.test ~\\.c\\.;
         if ($invalid_referer) {{ return 403; }}
         {TO}
       }} }}"
    ))
    .has(
      r#"{ when = "header.referer ~ '(?i)^https?://' && header.referer !~ '(?i)\\.c\\.' && header.referer !~ '(?i)^https?://(a\\.test|([^/]+[.])b\\.test)(:[0-9]+)?(/|$)'", answer = { status = 403 } },"#,
    )
    .is_all();
  }
}
