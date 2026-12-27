//! What all parts of the translation share: the notes, the names, and the sections of our config
//! that come into being when something first needs them.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use crate::folder::Folder;
use crate::logic::{Logic, quote};
use crate::notes::Notes;
use crate::out::{Entries, Section, Value, entry, table};
use crate::read::Directive;
use crate::scope::{Meaning, Part, Scope, built_in, escape, is_true, is_value, parts, variables};
use crate::values::Source;
use crate::words::{Names, Pattern};

/// How somebody wants the translation.
#[derive(Clone, Debug, Default)]
pub struct Options {
  /// Other ports for ours, so that both can run side by side.
  pub ports: Vec<(u16, u16)>,
}

/// One rule, before it is written.
#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
  pub when: Logic,
  pub entries: Entries,
}

impl Rule {
  pub fn new(when: Logic, entries: Entries) -> Self {
    Self { when, entries }
  }

  pub fn always(entries: Entries) -> Self {
    Self::new(Logic::Always, entries)
  }

  pub fn value(&self) -> Value {
    let when = self.when.when().map(|when| entry("when", when));
    table(
      when
        .into_iter()
        .chain(self.entries.iter().cloned())
        .collect(),
    )
  }

  /// Whether no request gets past it.
  pub fn is_end(&self) -> bool {
    let ends = |(key, _): &(String, Value)| {
      matches!(
        key.as_str(),
        "answer" | "redirect" | "fetch" | "go_to" | "refuse"
      )
    };
    self.when == Logic::Always && self.entries.iter().any(ends)
  }
}

/// A value that is not the same for all requests. The last case that holds counts.
pub type Cases = Vec<(Logic, String)>;

pub struct Import<'a> {
  pub folder: &'a dyn Folder,
  /// Names of files count from here.
  home: PathBuf,
  pub options: Options,
  pub notes: Notes,
  pub names: Names,
  /// By the name of the variable that they set.
  pub sources: BTreeMap<&'a str, Source<'a>>,
  pub upstreams: BTreeMap<&'a str, &'a Directive>,
  /// `limit_req_zone`, `limit_conn_zone` and the paths of caches, by the name of the zone.
  pub zones: BTreeMap<(&'static str, &'a str), &'a Directive>,
  /// What stands before the first section.
  pub general: Entries,
  pub limits: BTreeMap<&'static str, u64>,
  pub listeners: Vec<Section>,
  pub certificates: Vec<Section>,
  pub tables: Vec<Section>,
  pub limiters: Vec<Section>,
  pub caches: Vec<Section>,
  pub policies: Vec<Section>,
  pub servers: Vec<Section>,
  pub streams: Vec<Section>,
  pub pools: Vec<Section>,
  pub logs: Vec<Section>,
  /// Rules of the current server that need a route of their own, with its name.
  pub more_routes: Vec<(String, Vec<Rule>)>,
  /// Requests of the current server that an `if` keeps out of its log.
  pub unlogged: Vec<Logic>,
  /// The virtual servers with what is written about their logs, and the requests left out there.
  pub log_places: Vec<(String, Scope<'a>, Logic)>,
  /// Things made once for several places: what for, and the name that they got.
  pub made: BTreeMap<String, String>,
  /// Good to know, once each.
  pub hints: Vec<String>,
  hinted: HashSet<String>,
}

impl<'a> Import<'a> {
  pub fn new(folder: &'a dyn Folder, path: &Path, options: Options) -> Self {
    Self {
      folder,
      home: path.parent().map(Path::to_owned).unwrap_or_default(),
      options,
      notes: Notes::default(),
      names: Names::default(),
      sources: BTreeMap::new(),
      upstreams: BTreeMap::new(),
      zones: BTreeMap::new(),
      general: Vec::new(),
      limits: BTreeMap::new(),
      listeners: Vec::new(),
      certificates: Vec::new(),
      tables: Vec::new(),
      limiters: Vec::new(),
      caches: Vec::new(),
      policies: Vec::new(),
      servers: Vec::new(),
      streams: Vec::new(),
      pools: Vec::new(),
      logs: Vec::new(),
      more_routes: Vec::new(),
      unlogged: Vec::new(),
      log_places: Vec::new(),
      made: BTreeMap::new(),
      hints: Vec::new(),
      hinted: HashSet::new(),
    }
  }

  pub fn hint(&mut self, text: &str) {
    if self.hinted.insert(text.to_owned()) {
      self.hints.push(text.to_owned());
    }
  }

  /// A file such as a certificate, whose name counts from the folder of the config.
  pub fn conf_file(&self, file: &str) -> String {
    self.home.join(file).display().to_string()
  }

  /// A file such as a log. NGINX was built with a folder for them, which nobody can see here.
  pub fn whole_file(&mut self, file: &str) -> String {
    if !file.starts_with('/') {
      self.hint(
        "Folders and logs without a slash at the beginning are looked up next to nginx.conf here. \
         `nginx -V` says after --prefix= where NGINX looks for them.",
      );
    }
    self.conf_file(file)
  }

  /// Where the gateway writes instead, if NGINX has this in a folder of its own.
  pub fn own_place(file: &str) -> Option<String> {
    ["/var/log", "/var/cache"].iter().find_map(|above| {
      let rest = Path::new(file).strip_prefix(above).ok()?;
      let name = rest.strip_prefix("nginx").ok()?.to_str()?.replace('/', "-");
      let name = if name.is_empty() { "nginx" } else { &name };
      Some(format!("{above}/limentin/{name}"))
    })
  }

  /// For whatever only some users may read.
  pub fn hint_at_rights(&mut self) {
    self.hint(
      "NGINX starts as root, and the service of the gateway as the user `limentin`. Keys, sockets \
       and folders have to be open to that user. `limentin reload` names the first one that isn't, \
       and the old config stays in use.",
    );
  }

  /// The port that ours gets for one of NGINX.
  pub fn port(&self, port: u16) -> u16 {
    let mut ports = self.options.ports.iter();
    ports
      .find(|(from, _)| *from == port)
      .map_or(port, |(_, to)| *to)
  }

  /// A variable in our words.
  ///
  /// # Errors
  /// Says which one we don't have.
  pub fn meaning(&mut self, name: &str, scope: &Scope<'a>) -> Result<Meaning, String> {
    if let Some(brackets) = &scope.brackets {
      let number = match name.parse::<usize>() {
        Ok(number) => Some(number),
        Err(_) => brackets
          .names
          .iter()
          .position(|other| other == name)
          .map(|at| at + 1),
      };
      if let Some(number) = number {
        return Ok(Meaning::Template(format!("${{{number}}}")));
      }
    }
    if let Some(value) = scope.fixed.get(name) {
      return Ok(Meaning::Template(escape(value)));
    }
    if let Some(assigned) = scope.set.get(name) {
      if !assigned.changes.is_empty() {
        return Err(format!("${name} depends on conditions"));
      }
      let first = assigned.first.clone();
      // `set $x $x$y` would go around in a circle.
      let mut before = scope.clone();
      before.set.remove(name);
      return match parts(&first).as_slice() {
        [Part::Variable(only)] => self.meaning(only, &before),
        _ => self.template(&first, &before).map(Meaning::Template),
      };
    }
    if self.sources.contains_key(name) {
      return self.source_field(name, scope).map(Meaning::Field);
    }
    built_in(name).ok_or_else(|| format!("there is no value for ${name} here"))
  }

  /// A text of NGINX as a template of ours.
  ///
  /// # Errors
  /// Says which variable we don't have.
  pub fn template(&mut self, text: &str, scope: &Scope<'a>) -> Result<String, String> {
    let mut ours = String::new();
    let mut all = parts(text).into_iter().peekable();
    while let Some(part) = all.next() {
      match part {
        Part::Text(text) => ours.push_str(&escape(&text)),
        Part::Variable(name) if name == "is_args" => match all.next() {
          Some(Part::Variable(next)) if next == "args" || next == "query_string" => {
            ours.push_str("${with_query}");
          }
          _ => return Err("$is_args only means something before $args".to_owned()),
        },
        Part::Variable(name) => ours.push_str(&self.meaning(&name, scope)?.template()),
      }
    }
    Ok(ours)
  }

  /// A text whose variables may depend on conditions: what it is when. The last one that holds
  /// counts.
  ///
  /// # Errors
  /// When we don't have a variable, or several depend on conditions.
  pub fn cases(&mut self, text: &str, scope: &Scope<'a>) -> Result<Cases, String> {
    let mut changing = Vec::new();
    for name in variables(text) {
      let has_changes = scope
        .set
        .get(&name)
        .is_some_and(|one| !one.changes.is_empty());
      if (has_changes || self.has_variable_values(&name, scope)) && !changing.contains(&name) {
        changing.push(name);
      }
    }
    let name = match changing.as_slice() {
      [] => return Ok(vec![(Logic::Always, self.template(text, scope)?)]),
      [only] => only.clone(),
      _ => return Err("more than one of its variables depends on conditions".to_owned()),
    };
    let values = match scope.set.get(&name) {
      Some(assigned) => {
        let first = (Logic::Always, assigned.first.clone());
        std::iter::once(first)
          .chain(assigned.changes.iter().cloned())
          .collect()
      }
      None => self.source_cases(&name, scope)?,
    };
    let mut cases = Vec::new();
    for (when, value) in values {
      let value = text
        .replace(&format!("${{{name}}}"), &value)
        .replace(&format!("${name}"), &value);
      let mut before = scope.clone();
      before.set.remove(&name);
      cases.push((when, self.template(&value, &before)?));
    }
    Ok(cases)
  }

  /// When a variable is something for NGINX.
  pub fn holds(&mut self, name: &str, scope: &Scope<'a>) -> Result<Logic, String> {
    if let Some(value) = scope.fixed.get(name) {
      return Ok(fixed(!value.is_empty() && value != "0"));
    }
    if name == "https" {
      return Ok(Logic::test("scheme == 'https'"));
    }
    let is_from_table = !scope.set.contains_key(name) && self.sources.contains_key(name);
    let has_zero = is_from_table && self.source_values(name).contains(&"0");
    self.by_value(
      name,
      scope,
      |value| !value.is_empty() && value != "0",
      |field| {
        let is_something = is_true(field);
        Ok(match has_zero {
          true => is_something.and(Logic::Test(format!("{field} != '0'"))),
          false => is_something,
        })
      },
    )
  }

  /// When a variable has this value.
  pub fn equals(&mut self, name: &str, value: &str, scope: &Scope<'a>) -> Result<Logic, String> {
    if let Some(known) = scope.fixed.get(name) {
      return Ok(fixed(known == value));
    }
    if name == "https" {
      let is_https = Logic::test("scheme == 'https'");
      return match value {
        "on" => Ok(is_https),
        "" => Ok(is_https.not()),
        _ => Ok(Logic::Never),
      };
    }
    if name == "server_protocol" {
      let version = value.trim_start_matches("HTTP/").trim_end_matches(".0");
      let version = if version == "1" { "1.0" } else { version };
      return Ok(Logic::Test(format!("version == {}", quote(version))));
    }
    self.by_value(
      name,
      scope,
      |other| other == value,
      |field| Ok(is_value(field, value)),
    )
  }

  /// When a variable fits a regular expression, and the names of its brackets.
  pub fn matches(
    &mut self,
    name: &str,
    text: &str,
    ignore_case: bool,
    scope: &Scope<'a>,
  ) -> Result<(Logic, Vec<String>), String> {
    let pattern = Pattern::new(text, ignore_case)?;
    let test = |field: &str| Ok(pattern.test(field));
    let logic = self.by_value(name, scope, |value| pattern.is_in(value), test)?;
    Ok((logic, pattern.names))
  }

  /// Asks a field, or works out the answer from the values that `set` gave a variable.
  fn by_value(
    &mut self,
    name: &str,
    scope: &Scope<'a>,
    fits: impl Fn(&str) -> bool,
    ask: impl Fn(&str) -> Result<Logic, String>,
  ) -> Result<Logic, String> {
    if let Some(assigned) = scope.set.get(name) {
      let is_plain = |value: &str| variables(value).is_empty();
      let all = std::iter::once(&assigned.first).chain(assigned.changes.iter().map(|one| &one.1));
      if all.clone().all(|value| is_plain(value)) {
        let mut logic = fixed(fits(&assigned.first));
        for (when, value) in &assigned.changes {
          logic = match fits(value) {
            true => when.clone().or(logic),
            false => when.clone().not().and(logic),
          };
        }
        return Ok(logic);
      }
    }
    match self.meaning(name, scope)? {
      Meaning::Field(field) => ask(&field),
      Meaning::Template(_) => Err(format!("a condition can't ask about ${name} here")),
    }
  }
}

fn fixed(holds: bool) -> Logic {
  if holds { Logic::Always } else { Logic::Never }
}
