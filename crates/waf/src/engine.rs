//! The only file that knows which engine reads the rules.

use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use http::HeaderMap;
use limentin_config::{Exception, Filter, FilterField, RuleChoice};
use regex::Regex;
use zentinel_modsec::variables::MutableCollection;
use zentinel_modsec::{ModSecurity, Transaction};

use crate::filter::Head;
use crate::finding::{Finding, field_of, sample};
use crate::pattern::PathPattern;
use crate::warnings::without_warnings;

/// Of the OWASP Core Rule Set that comes with the gateway.
pub const RULES_VERSION: &str = "4.32.0";

macro_rules! rules {
  ($($name:literal),* $(,)?) => {
    [$(($name, include_str!(concat!("../crs/", $name)))),*]
  };
}

/// Its files, as they were published.
const FILES: [(&str, &str); 47] = rules![
  "REQUEST-901-INITIALIZATION.conf",
  "REQUEST-905-COMMON-EXCEPTIONS.conf",
  "REQUEST-911-METHOD-ENFORCEMENT.conf",
  "REQUEST-913-SCANNER-DETECTION.conf",
  "REQUEST-920-PROTOCOL-ENFORCEMENT.conf",
  "REQUEST-921-PROTOCOL-ATTACK.conf",
  "REQUEST-922-MULTIPART-ATTACK.conf",
  "REQUEST-930-APPLICATION-ATTACK-LFI.conf",
  "REQUEST-931-APPLICATION-ATTACK-RFI.conf",
  "REQUEST-932-APPLICATION-ATTACK-RCE.conf",
  "REQUEST-933-APPLICATION-ATTACK-PHP.conf",
  "REQUEST-934-APPLICATION-ATTACK-GENERIC.conf",
  "REQUEST-941-APPLICATION-ATTACK-XSS.conf",
  "REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
  "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf",
  "REQUEST-944-APPLICATION-ATTACK-JAVA.conf",
  "REQUEST-949-BLOCKING-EVALUATION.conf",
  "REQUEST-999-COMMON-EXCEPTIONS-AFTER.conf",
  "RESPONSE-950-DATA-LEAKAGES.conf",
  "RESPONSE-951-DATA-LEAKAGES-SQL.conf",
  "RESPONSE-952-DATA-LEAKAGES-JAVA.conf",
  "RESPONSE-953-DATA-LEAKAGES-PHP.conf",
  "RESPONSE-954-DATA-LEAKAGES-IIS.conf",
  "RESPONSE-955-WEB-SHELLS.conf",
  "RESPONSE-956-DATA-LEAKAGES-RUBY.conf",
  "RESPONSE-959-BLOCKING-EVALUATION.conf",
  "RESPONSE-980-CORRELATION.conf",
  "ai-critical-artifacts.data",
  "asp-dotnet-errors.data",
  "crs-setup.conf",
  "iis-errors.data",
  "java-classes.data",
  "lfi-os-files.data",
  "php-errors.data",
  "php-function-names-933150.data",
  "php-variables.data",
  "restricted-files.data",
  "ruby-errors.data",
  "sql-errors.data",
  "ssrf-no-scheme.data",
  "ssrf.data",
  "unicode.mapping",
  "unix-shell-aliases.data",
  "unix-shell-builtins.data",
  "unix-shell.data",
  "web-shells-asp.data",
  "web-shells-php.data",
];

/// Rules of our own have numbers from here on, up to 99999.
const OWN_RULES: usize = 99_000;

/// How a body has to be read, and what becomes of one that can't be. Whatever the rules can't
/// read, an application might.
const READING: &str = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimitAction Reject
SecResponseBodyAccess On
SecResponseBodyLimitAction ProcessPartial
SecResponseBodyMimeType text/plain text/html text/xml application/json application/xml
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/(?:[a-z0-9.-]+[+])?json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,t:none,log,deny,status:400,msg:'The body is not what its type says',severity:2"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:200003,phase:2,t:none,log,deny,status:400,msg:'The parts of the body can be read in two ways',severity:2"
"#;

/// Bodies that applications usually take. The first ones are those of the rule set itself.
const TYPES: [&str; 12] = [
  "application/x-www-form-urlencoded",
  "multipart/form-data",
  "text/xml",
  "application/xml",
  "application/soap+xml",
  "application/json",
  "application/merge-patch+json",
  "application/json-patch+json",
  "application/grpc",
  "application/grpc+proto",
  "application/grpc-web",
  "application/grpc-web+proto",
];

/// The rules of one filter, ready to use.
pub struct Engine {
  rules: ModSecurity,
  /// Where each exception with a path counts, and the name of the variable that turns it on.
  places: Vec<(PathPattern, String)>,
  level: u32,
  mask: Vec<String>,
}

/// What the rules say so far.
#[derive(Debug, Default)]
pub struct Look {
  pub findings: Vec<Finding>,
  pub score: u32,
  /// The status that a rule wants for this.
  pub refused: Option<u16>,
}

impl Engine {
  /// Reads all rules. `None` if the filter has none.
  ///
  /// # Errors
  /// Says which rule is wrong.
  pub fn load(filter: &Filter) -> Result<Option<Self>, String> {
    if filter.attacks.is_none() && filter.own_rules.is_empty() {
      return Ok(None);
    }
    // The engine only reads files, and is done with them once it is loaded.
    let unpacked = tempfile::tempdir().map_err(|error| format!("a folder for rules: {error}"))?;
    let folder = match filter.attacks.as_ref().map(|attacks| &attacks.folder) {
      None => None,
      Some(Some(folder)) => Some(folder.clone()),
      Some(None) => {
        for (name, content) in FILES {
          let path = unpacked.path().join(name);
          std::fs::write(&path, content).map_err(|error| format!("{}: {error}", path.display()))?;
        }
        Some(unpacked.path().to_owned())
      }
    };
    let files = files(folder.as_deref(), &filter.own_rules)?;
    let mut texts = READING.to_owned();
    for file in &files.all {
      let text = std::fs::read_to_string(file);
      texts.push_str(&text.map_err(|error| format!("{}: {error}", file.display()))?);
      texts.push('\n');
    }
    let own = files
      .own
      .iter()
      .filter_map(|file| std::fs::read_to_string(file).ok());
    let own: String = own.collect();
    let (exceptions, places) = exceptions(&filter.exceptions, &texts, &own)?;
    let text = config(filter, &files, &exceptions);
    let read = || ModSecurity::from_string(&text).map_err(|error| error.to_string());
    let rules = without_warnings(read)?;
    Ok(Some(Self {
      rules,
      places,
      level: filter.attacks.as_ref().map_or(4, |attacks| attacks.level),
      mask: filter.mask.clone(),
    }))
  }

  /// Runs the rules about requests. Without a body, those about bodies see an empty one.
  ///
  /// # Errors
  /// When the engine can't read the request at all.
  pub fn read(&self, head: &Head, body: &[u8]) -> Result<(Run, Look), String> {
    // It reads bytes of strangers, and it isn't ours.
    let read = AssertUnwindSafe(|| self.read_unguarded(head, body));
    catch_unwind(read).unwrap_or_else(|_| Err("the engine broke off".to_owned()))
  }

  fn read_unguarded(&self, head: &Head, body: &[u8]) -> Result<(Run, Look), String> {
    let wrong = |error: zentinel_modsec::Error| error.to_string();
    let places = self.places.iter();
    let places = places.filter(|(pattern, _)| pattern.covers(head.path));
    let places: Vec<String> = places.map(|(_, name)| name.clone()).collect();
    let mut transaction = self.start(&places);
    transaction.set_client_addr(&head.client.ip().to_string(), head.client.port());
    let version = match head.version {
      http::Version::HTTP_3 => "HTTP/3",
      http::Version::HTTP_2 => "HTTP/2.0",
      http::Version::HTTP_10 => "HTTP/1.0",
      _ => "HTTP/1.1",
    };
    transaction
      .process_uri(head.uri, head.method, version)
      .map_err(wrong)?;
    if !head.headers.contains_key(http::header::HOST) {
      // HTTP/2 and HTTP/3 have another place for it.
      transaction
        .add_request_header("Host", head.host)
        .map_err(wrong)?;
    }
    for (name, value) in head.headers {
      transaction
        .add_request_header_bytes(name.as_str().as_bytes(), value.as_bytes())
        .map_err(wrong)?;
    }
    transaction.process_request_headers().map_err(wrong)?;
    if !transaction.has_intervention() {
      if !body.is_empty() {
        transaction.append_request_body(body).map_err(wrong)?;
      }
      transaction.process_request_body().map_err(wrong)?;
    }
    let mut run = Run {
      transaction,
      places,
      messages: 0,
    };
    let look = run.look("blocking_inbound_anomaly_score", self.level, &self.mask);
    Ok((run, look))
  }

  fn start(&self, places: &[String]) -> Transaction {
    let mut transaction = self.rules.new_transaction();
    for place in places {
      transaction.tx_mut().set(place.clone(), "1".to_owned());
    }
    transaction
  }

  /// Runs the rules about answers. `body` may be only the start of it.
  ///
  /// # Errors
  /// When the engine can't read the answer at all.
  pub fn read_answer(
    &self,
    run: &mut Run,
    (status, headers): (u16, &HeaderMap),
    body: &[u8],
  ) -> Result<Look, String> {
    let wrong = |error: zentinel_modsec::Error| error.to_string();
    let read = AssertUnwindSafe(|| {
      if run.transaction.has_intervention() {
        // It is over for the engine, but the filter only watches. The answer gets a start of its
        // own, after a request that nobody minds.
        run.transaction = self.start(&run.places);
        let transaction = &mut run.transaction;
        transaction
          .process_uri("/", "GET", "HTTP/1.1")
          .map_err(wrong)?;
        for (name, value) in [("Host", "a"), ("User-Agent", "a"), ("Accept", "*/*")] {
          transaction.add_request_header(name, value).map_err(wrong)?;
        }
        transaction.process_request_headers().map_err(wrong)?;
        run.messages = transaction.messages().len();
      }
      let transaction = &mut run.transaction;
      transaction.set_response_status(status, "HTTP/1.1");
      for (name, value) in headers {
        transaction
          .add_response_header_bytes(name.as_str().as_bytes(), value.as_bytes())
          .map_err(wrong)?;
      }
      transaction.process_response_headers().map_err(wrong)?;
      if !transaction.has_intervention() {
        transaction.append_response_body(body).map_err(wrong)?;
        transaction.process_response_body().map_err(wrong)?;
      }
      Ok(run.look("blocking_outbound_anomaly_score", self.level, &self.mask))
    });
    catch_unwind(read).unwrap_or_else(|_| Err("the engine broke off".to_owned()))
  }

  pub fn count(&self) -> usize {
    self.rules.rule_count()
  }
}

/// One request on its way through the rules.
pub struct Run {
  transaction: Transaction,
  /// The exceptions that count for its path.
  places: Vec<String>,
  /// How many were told already.
  messages: usize,
}

impl Run {
  /// What is new since the last look.
  fn look(&mut self, score: &str, level: u32, mask: &[String]) -> Look {
    let mut look = Look {
      refused: self.transaction.intervention().map(|one| one.status),
      ..Look::default()
    };
    let values = self.transaction.tx().values(score).iter();
    look.score = values
      .filter_map(|value| value.parse().ok())
      .max()
      .unwrap_or(0);
    let messages = self.transaction.messages();
    let new = messages.get(self.messages..).unwrap_or_default();
    for message in new {
      let (Some(rule), Some(reason)) = (&message.rule_id, &message.msg) else {
        continue;
      };
      // They only add up what the others found.
      if ["949", "959", "980"]
        .iter()
        .any(|sum| rule.starts_with(sum))
      {
        continue;
      }
      let of_level = |tag: &String| tag.strip_prefix("paranoia-level/")?.parse::<u32>().ok();
      let counts = message.tags.iter().find_map(of_level).unwrap_or(1) <= level;
      let matches = self.transaction.matched_data().iter();
      let matches = matches.filter(|one| {
        // What another part of the same rule found already.
        one.rule_id.as_ref() == Some(rule) && !one.variable.starts_with("MATCHED_VAR")
      });
      let mut is_told = false;
      for one in matches {
        let part = one.matched_portion.as_ref().filter(|part| !part.is_empty());
        let field = field_of(&one.variable);
        let finding = Finding {
          rule: rule.clone(),
          reason: reason.clone(),
          place: match &field {
            Some(field) => field.text(),
            None => one.variable.clone(),
          },
          sample: sample(&one.variable, part.unwrap_or(&one.value), mask),
          counts,
          field,
        };
        is_told = true;
        // Rules of several parts look at the same place more than once.
        let is_same = |other: &Finding| other.rule == *rule && other.place == finding.place;
        if !look.findings.iter().any(is_same) {
          look.findings.push(finding);
        }
      }
      if !is_told {
        let mut finding = Finding::own(rule, reason.clone(), None);
        finding.counts = counts;
        look.findings.push(finding);
      }
    }
    self.messages = messages.len();
    look
  }
}

struct Files {
  setup: Option<PathBuf>,
  letters: Option<PathBuf>,
  rules: Vec<PathBuf>,
  own: Vec<PathBuf>,
  /// All with rules in them.
  all: Vec<PathBuf>,
}

fn files(folder: Option<&Path>, own: &[PathBuf]) -> Result<Files, String> {
  let mut files = Files {
    setup: None,
    letters: None,
    rules: Vec::new(),
    own: Vec::new(),
    all: Vec::new(),
  };
  if let Some(folder) = folder {
    // As it was published, the rules are in a folder of their own.
    let inner = folder.join("rules");
    let rules = if inner.is_dir() { &inner } else { folder };
    let entries = std::fs::read_dir(rules);
    for entry in entries.map_err(|error| format!("{}: {error}", rules.display()))? {
      let path = entry.map_err(|error| error.to_string())?.path();
      let name = path.file_name().and_then(|name| name.to_str());
      let name = name.unwrap_or_default();
      let is_rule = name.starts_with("REQUEST-") || name.starts_with("RESPONSE-");
      if is_rule && path.extension().is_some_and(|end| end == "conf") {
        files.rules.push(path);
      }
    }
    if files.rules.is_empty() {
      return Err(format!(
        "{}: there is no file such as REQUEST-901-INITIALIZATION.conf in it",
        rules.display()
      ));
    }
    files.rules.sort_unstable();
    let setup = ["crs-setup.conf", "crs-setup.conf.example"];
    let setup = setup.iter().map(|name| folder.join(name));
    files.setup = setup.into_iter().find(|path| path.is_file());
    files.letters = Some(folder.join("unicode.mapping")).filter(|path| path.is_file());
  }
  for path in own {
    // The engine reads them later, from a text without a place of its own.
    let path = std::path::absolute(path);
    files.own.push(path.map_err(|error| error.to_string())?);
  }
  files.all = [files.rules.clone(), files.own.clone()].concat();
  let all = files.all.iter().chain(&files.setup).chain(&files.letters);
  for path in all {
    if path
      .to_str()
      .is_none_or(|path| path.contains(['"', '\n', '*', '?', '[']))
    {
      return Err(format!(
        "{}: a path of rules can't have such letters",
        path.display()
      ));
    }
  }
  Ok(files)
}

fn config(filter: &Filter, files: &Files, exceptions: &str) -> String {
  let mut text = READING.to_owned();
  let answers = filter.answers.map_or(1, |answers| answers.most_body);
  let mut add = |line: std::fmt::Arguments| {
    let _ = writeln!(text, "{line}");
  };
  add(format_args!("SecRequestBodyLimit {}", filter.most_body));
  add(format_args!("SecResponseBodyLimit {answers}"));
  if let Some(letters) = &files.letters {
    add(format_args!(
      "SecUnicodeMapFile {} 20127",
      letters.display()
    ));
  }
  if let Some(setup) = &files.setup {
    add(format_args!("Include \"{}\"", setup.display()));
  }
  if let Some(attacks) = &filter.attacks {
    let mut settings = vec![
      ("blocking_paranoia_level".to_owned(), attacks.level),
      ("detection_paranoia_level".to_owned(), attacks.watch_level),
      ("inbound_anomaly_score_threshold".to_owned(), attacks.score),
    ];
    if let Some(answers) = filter.answers {
      settings.push(("outbound_anomaly_score_threshold".to_owned(), answers.score));
    }
    settings.extend(attacks.settings.iter().cloned());
    let all = settings.iter();
    let all: String = all
      .map(|(name, value)| format!(",setvar:tx.{name}={value}"))
      .collect();
    let methods: Vec<String> = attacks
      .methods
      .iter()
      .map(|method| format!("|{method}|"))
      .collect();
    let types = TYPES
      .into_iter()
      .chain(attacks.types.iter().map(String::as_str));
    let types: Vec<String> = types.map(|kind| format!("|{kind}|")).collect();
    add(format_args!(
      "SecAction \"id:{OWN_RULES},phase:1,pass,nolog{all},setvar:'tx.allowed_methods={}',\
       setvar:'tx.allowed_request_content_type={}'\"",
      methods.join(" "),
      types.join(" ")
    ));
  }
  add(format_args!("{exceptions}"));
  for file in files.rules.iter().chain(&files.own) {
    add(format_args!("Include \"{}\"", file.display()));
  }
  text
}

/// The exceptions in the language of the rules, and where those with a path count.
fn exceptions(
  exceptions: &[Exception],
  rules: &str,
  own_rules: &str,
) -> Result<(String, Vec<(PathPattern, String)>), String> {
  let find = |pattern: &str| Regex::new(pattern).map_err(|error| error.to_string());
  let id = find(r"\bid:'?(\d+)")?;
  let numbers_in = |text: &str| -> Vec<u32> {
    let found = id.captures_iter(text);
    found
      .filter_map(|found| found.get(1)?.as_str().parse().ok())
      .collect()
  };
  let numbers = numbers_in(rules);
  let tags: Vec<&str> = find(r"\btag:'?([^',\x22]+)")?
    .captures_iter(rules)
    .filter_map(|found| Some(found.get(1)?.as_str()))
    .collect();
  let (mut text, mut places) = (String::new(), Vec::new());
  for (place, exception) in exceptions.iter().enumerate() {
    let target = exception.field.as_ref().map(|field| match field {
      FilterField::Value(name) => format!("ARGS:{name}"),
      FilterField::Cookie(name) => format!("REQUEST_COOKIES:{name}"),
      FilterField::Header(name) => format!("REQUEST_HEADERS:{name}"),
    });
    let changes: Vec<String> = match (&exception.rule, target) {
      (Some(RuleChoice::Named(name)), _) if name.starts_with("api-") => continue,
      (None, None) => vec!["ctl:ruleEngine=Off".to_owned()],
      (None, Some(target)) => {
        // All of the OWASP rules have this tag, but nobody can expect it of others.
        let mut changes = vec![format!("ctl:ruleRemoveTargetByTag=OWASP_CRS;{target}")];
        for number in numbers_in(own_rules) {
          changes.push(format!("ctl:ruleRemoveTargetById={number};{target}"));
        }
        changes
      }
      (Some(RuleChoice::Numbers(from, to)), target) => {
        let chosen = numbers.iter().filter(|number| (from..=to).contains(number));
        let chosen: Vec<_> = chosen.collect();
        if chosen.is_empty() {
          return Err(format!("except {}: there is no rule {from}", place + 1));
        }
        match target {
          None => vec![format!("ctl:ruleRemoveById={from}-{to}")],
          Some(target) => {
            let one = |number| format!("ctl:ruleRemoveTargetById={number};{target}");
            chosen.into_iter().map(one).collect()
          }
        }
      }
      (Some(RuleChoice::Named(name)), target) => {
        if !tags.contains(&name.as_str()) {
          return Err(format!("except {}: no rule has the tag {name}", place + 1));
        }
        vec![match target {
          None => format!("ctl:ruleRemoveByTag={name}"),
          Some(target) => format!("ctl:ruleRemoveTargetByTag={name};{target}"),
        }]
      }
    };
    let id = OWN_RULES + 1 + place;
    let start = match &exception.path {
      None => "SecAction".to_owned(),
      Some(path) => {
        let name = format!("limentin_except_{place}");
        let start = format!("SecRule TX:{name} \"@eq 1\"");
        places.push((PathPattern::new(path), name));
        start
      }
    };
    let changes = changes.join(",");
    let _ = writeln!(text, "{start} \"id:{id},phase:1,pass,nolog,{changes}\"");
  }
  Ok((text, places))
}
