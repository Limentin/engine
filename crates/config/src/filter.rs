//! What to look for in requests and answers that may be attacks, and which bots may come in.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use http::Method;
use limentin_base::Name;
use limentin_expression::Network;

use crate::LogTarget;
use crate::check::{Result, above_zero, check_name, count, wrong};
use crate::file_filter as file;

/// The most rules and paths that a request can be tried with stay below these.
const MOST_EXCEPTIONS: usize = 1000;
const MOST_LEVEL: u32 = 4;
/// Of a body or an answer. It is in memory as a whole.
const MOST_KB: u32 = 64 * 1024;
/// More takes a phone minutes.
const MOST_WORK: u32 = 24;

/// Looks for attacks in requests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Filter {
  pub name: Name,
  pub mode: FilterMode,
  pub attacks: Option<Attacks>,
  /// More rules, in the language of `ModSecurity`.
  pub own_rules: Vec<PathBuf>,
  /// Of the body of a request.
  pub most_body: usize,
  pub longer: Longer,
  /// How long a request waits for the filter.
  pub wait: Duration,
  pub answers: Option<AnswerCheck>,
  pub api: Option<Api>,
  pub exceptions: Vec<Exception>,
  /// More names of values that nobody should read in a log.
  pub mask: Vec<String>,
  /// A line of JSON for each request in which something was found.
  pub log: Option<LogTarget>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilterMode {
  /// Only says what it would refuse.
  Watch,
  Block,
}

/// The OWASP Core Rule Set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attacks {
  /// Without it: those that come with the gateway.
  pub folder: Option<PathBuf>,
  /// Which rules count, from 1 to 4. More find more, also where nothing is wrong.
  pub level: u32,
  /// Rules up to this level say what they find, without counting.
  pub watch_level: u32,
  /// Of all findings together. A request with as much is refused.
  pub score: u32,
  pub methods: Vec<Method>,
  /// Types of bodies that are allowed, besides those of forms, JSON and XML.
  pub types: Vec<String>,
  pub settings: Vec<(String, u32)>,
}

/// What becomes of a body that is longer than what the filter reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Longer {
  Refuse,
  /// Only the rest of the request is checked.
  Pass,
}

/// Looks for errors and data that leak out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnswerCheck {
  pub score: u32,
  /// Only this much from the start is read.
  pub most_body: usize,
}

/// A description of an API (`OpenAPI`) that requests have to follow.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Api {
  pub file: PathBuf,
  /// What comes in front of the paths in the file, without a slash at the end.
  pub below: String,
  /// Whether paths that aren't in the file are refused.
  pub only_known_paths: bool,
}

/// Something that isn't an attack here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Exception {
  /// Without it: all rules.
  pub rule: Option<RuleChoice>,
  /// This path and all below it. A `*` stands for one part.
  pub path: Option<String>,
  pub field: Option<FilterField>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuleChoice {
  /// From the first to the last.
  Numbers(u32, u32),
  /// Such as `attack-sqli`, or one of ours, such as `api-body`.
  Named(String),
}

/// A part of a request that rules look at.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FilterField {
  /// Of the query, a form, or JSON, where `json.user.name` is a name.
  Value(String),
  Cookie(String),
  Header(String),
}

impl FilterField {
  fn parse(what: &str, text: &str) -> Result<Self> {
    match text.split_once('.') {
      Some((_, name)) if !is_good_name(name) => wrong(format!(
        "{what}: field {text:?} has a letter that it can't have"
      )),
      Some(("value", name)) => Ok(Self::Value(name.to_owned())),
      Some(("cookie", name)) => Ok(Self::Cookie(name.to_owned())),
      Some(("header", name)) => Ok(Self::Header(name.to_ascii_lowercase())),
      _ => wrong(format!(
        "{what}: a field is value.x, cookie.x or header.x, not {text:?}"
      )),
    }
  }

  /// Whether an exception can name it.
  #[must_use]
  pub fn is_writable(&self) -> bool {
    let (Self::Value(name) | Self::Cookie(name) | Self::Header(name)) = self;
    is_good_name(name)
  }

  /// As it is written in the config.
  #[must_use]
  pub fn text(&self) -> String {
    match self {
      Self::Value(name) => format!("value.{name}"),
      Self::Cookie(name) => format!("cookie.{name}"),
      Self::Header(name) => format!("header.{name}"),
    }
  }
}

fn is_good_name(name: &str) -> bool {
  let is_good = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.[]$".contains(&byte);
  !name.is_empty() && name.len() <= 200 && name.bytes().all(is_good)
}

/// Who may come in without a person in front of the screen.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bots {
  pub name: Name,
  pub known: Vec<KnownBot>,
  pub challenge: Option<Challenge>,
}

/// A bot that is welcome, if it comes from where its owner says.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KnownBot {
  pub name: String,
  /// A part of the header `User-Agent`, in lowercase.
  pub agent: String,
  pub networks: Vec<Network>,
  /// Lists of networks as Google and others publish them.
  pub files: Vec<PathBuf>,
}

/// A riddle that costs a browser a moment, and those who send thousands of requests a lot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Challenge {
  /// Each one more doubles the work.
  pub work_bits: u32,
  /// How long an answer is good.
  pub lifetime: Duration,
  pub cookie: String,
}

pub fn check_mode(what: &str, mode: &str) -> Result<FilterMode> {
  match mode {
    "watch" => Ok(FilterMode::Watch),
    "block" => Ok(FilterMode::Block),
    other => wrong(format!("{what}: mode is watch or block, not {other:?}")),
  }
}

fn refuses(what: &str, name: &str, value: &str) -> Result<bool> {
  match value {
    "refuse" => Ok(true),
    "pass" => Ok(false),
    other => wrong(format!("{what}: {name} is refuse or pass, not {other:?}")),
  }
}

pub fn check_filter(filter: file::Filter) -> Result<Filter> {
  let name = check_name("filter", &filter.name)?;
  if name.as_str() == "off" {
    return wrong("a filter can't be named off, which is what a route without one says".to_owned());
  }
  let what = format!("filter {name}");
  if !filter.attacks && filter.own_rules.is_empty() && filter.api.is_none() {
    return wrong(format!(
      "{what}: it looks for nothing, so it needs attacks, own_rules or api"
    ));
  }
  if !filter.attacks && (filter.rules_folder.is_some() || !filter.settings.is_empty()) {
    return wrong(format!(
      "{what}: rules_folder and settings are for attacks, which are off"
    ));
  }
  if filter.exceptions.len() > MOST_EXCEPTIONS {
    return wrong(format!("{what}: more than {MOST_EXCEPTIONS} exceptions"));
  }
  let kilobytes = |name: &str, value: u32| match value {
    1..=MOST_KB => Ok(count(name, value)? * 1024),
    _ => wrong(format!("{what}: {name} is from 1 to {MOST_KB}")),
  };
  let exceptions = filter.exceptions.into_iter();
  Ok(Filter {
    mode: check_mode(&what, &filter.mode)?,
    attacks: match filter.attacks {
      false => None,
      true => Some(check_attacks(
        &what,
        filter.rules_folder,
        (filter.level, filter.watch_level.unwrap_or(filter.level)),
        filter.score,
        (&filter.methods, filter.types),
        filter.settings,
      )?),
    },
    own_rules: filter.own_rules.iter().map(PathBuf::from).collect(),
    most_body: kilobytes("body_kb", filter.body_kb)?,
    longer: match refuses(&what, "longer", &filter.longer)? {
      true => Longer::Refuse,
      false => Longer::Pass,
    },
    wait: Duration::from_millis(u64::from(above_zero(
      &format!("{what}: wait_ms"),
      filter.wait_ms,
    )?)),
    answers: match filter.answers {
      None => None,
      Some(answers) => Some(AnswerCheck {
        score: above_zero(&format!("{what}: answers: score"), answers.score)?,
        most_body: kilobytes("answers: body_kb", answers.body_kb)?,
      }),
    },
    api: filter.api.map(|api| check_api(&what, api)).transpose()?,
    exceptions: exceptions
      .enumerate()
      .map(|(place, one)| check_exception(&format!("{what}: except {}", place + 1), one))
      .collect::<Result<_>>()?,
    mask: filter.mask,
    log: filter.log.map(|to| match to.as_str() {
      "console" => LogTarget::Console,
      _ => LogTarget::File(to.into()),
    }),
    name,
  })
}

fn check_attacks(
  what: &str,
  folder: Option<String>,
  (level, watch_level): (u32, u32),
  score: u32,
  (methods, types): (&[String], Vec<String>),
  settings: BTreeMap<String, u32>,
) -> Result<Attacks> {
  if !(1..=MOST_LEVEL).contains(&level) || !(level..=MOST_LEVEL).contains(&watch_level) {
    return wrong(format!(
      "{what}: level is from 1 to {MOST_LEVEL}, and watch_level from there to {MOST_LEVEL}"
    ));
  }
  let method = |text: &String| match Method::from_bytes(text.as_bytes()) {
    Ok(method) if text.bytes().all(|byte| byte.is_ascii_uppercase()) => Ok(method),
    _ => wrong(format!("{what}: {text:?} is no method")),
  };
  let setting = |(name, value): (String, u32)| {
    let is_good = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';
    if name.is_empty() || !name.bytes().all(is_good) {
      return wrong(format!(
        "{what}: settings: {name:?} is no name such as max_num_args"
      ));
    }
    Ok((name, value))
  };
  let is_type = |text: &String| {
    let is_good = |byte: u8| byte.is_ascii_alphanumeric() || b"/.+-_".contains(&byte);
    text.contains('/') && text.bytes().all(is_good)
  };
  if let Some(kind) = types.iter().find(|kind| !is_type(kind)) {
    return wrong(format!("{what}: {kind:?} is no type such as text/csv"));
  }
  Ok(Attacks {
    types,
    folder: folder.map(PathBuf::from),
    level,
    watch_level,
    score: above_zero(&format!("{what}: score"), score)?,
    methods: methods.iter().map(method).collect::<Result<_>>()?,
    settings: settings.into_iter().map(setting).collect::<Result<_>>()?,
  })
}

fn check_api(what: &str, api: file::Api) -> Result<Api> {
  let below = api.below.trim_end_matches('/');
  if !below.is_empty() && !below.starts_with('/') {
    return wrong(format!("{what}: api: below starts with a slash"));
  }
  Ok(Api {
    file: api.file.into(),
    below: below.to_owned(),
    only_known_paths: refuses(what, "api: other_paths", &api.other_paths)?,
  })
}

fn check_exception(what: &str, exception: file::Exception) -> Result<Exception> {
  if exception.rule.is_none() && exception.path.is_none() && exception.field.is_none() {
    return wrong(format!("{what}: it would turn off everything"));
  }
  let is_good = |path: &String| path.starts_with('/') && !path.contains(['?', '#']);
  if let Some(path) = exception.path.as_ref().filter(|path| !is_good(path)) {
    return wrong(format!("{what}: {path:?} is no path"));
  }
  let choose = |rule: file::RuleName| {
    let rule = match rule {
      file::RuleName::Number(number) => return Ok(RuleChoice::Numbers(number, number)),
      file::RuleName::Text(text) => text,
    };
    let name = |byte: u8| byte.is_ascii_alphanumeric() || b"-_/".contains(&byte);
    let (from, to) = rule.split_once('-').unwrap_or((&rule, &rule));
    match (from.parse(), to.parse()) {
      (Ok(from), Ok(to)) if from <= to => Ok(RuleChoice::Numbers(from, to)),
      (Err(_), _) if !rule.is_empty() && rule.bytes().all(name) => Ok(RuleChoice::Named(rule)),
      _ => wrong(format!(
        "{what}: a rule is a number, a range such as 942000-942999, or a name such as attack-sqli, \
         not {rule:?}"
      )),
    }
  };
  let field = exception.field.map(|text| FilterField::parse(what, &text));
  Ok(Exception {
    rule: exception.rule.map(choose).transpose()?,
    path: exception.path,
    field: field.transpose()?,
  })
}

pub fn check_bots(bots: file::Bots) -> Result<Bots> {
  let name = check_name("bots", &bots.name)?;
  let what = format!("bots {name}");
  if bots.known.is_empty() && !bots.challenge {
    return wrong(format!("{what}: it needs known bots, a challenge or both"));
  }
  if !(1..=MOST_WORK).contains(&bots.work_bits) {
    return wrong(format!("{what}: work_bits is from 1 to {MOST_WORK}"));
  }
  let is_letter = |byte: u8| byte.is_ascii_alphanumeric() || b"-_".contains(&byte);
  if bots.cookie.is_empty() || !bots.cookie.bytes().all(is_letter) {
    return wrong(format!("{what}: {:?} is no name for a cookie", bots.cookie));
  }
  let known = |bot: file::KnownBot| {
    let what = format!("{what}: known bot {}", bot.name);
    if bot.networks.is_empty() && bot.files.is_empty() {
      return wrong(format!(
        "{what}: anybody can take its name, so it needs networks or files"
      ));
    }
    if bot.agent.is_empty() {
      return wrong(format!("{what}: agent is a part of its User-Agent"));
    }
    let network = |text: &String| {
      Network::parse(text).map_or_else(|| wrong(format!("{what}: {text:?} is no network")), Ok)
    };
    Ok(KnownBot {
      agent: bot.agent.to_ascii_lowercase(),
      networks: bot.networks.iter().map(network).collect::<Result<_>>()?,
      files: bot.files.into_iter().map(PathBuf::from).collect(),
      name: bot.name,
    })
  };
  let hours = above_zero(&format!("{what}: hours"), bots.hours)?;
  Ok(Bots {
    known: bots.known.into_iter().map(known).collect::<Result<_>>()?,
    challenge: bots.challenge.then(|| Challenge {
      work_bits: bots.work_bits,
      lifetime: Duration::from_secs(u64::from(hours) * 3600),
      cookie: bots.cookie,
    }),
    name,
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::Config;

  fn load(more: &str) -> std::result::Result<Config, String> {
    let text = format!(
      "[[virtual_servers]]\nname = \"a\"\nlisten = \"127.0.0.1:18080\"\nroutes = [{{ path = \"/\", \
       pool = \"p\" }}]\n[[pools]]\nname = \"p\"\nservers = [\"127.0.0.1:1\"]\n{more}"
    );
    Config::parse(&text).map_err(|error| error.to_string())
  }

  #[test]
  fn a_filter_watches_unless_it_says_more() {
    let config = load("[[filters]]\nname = \"web\"").expect("a config");
    let filter = config.filters.first().expect("a filter");
    assert_eq!(filter.mode, FilterMode::Watch);
    assert_eq!(filter.longer, Longer::Refuse);
    assert_eq!(filter.answers, None);
    let attacks = filter.attacks.as_ref().expect("the usual rules");
    assert_eq!(
      (attacks.level, attacks.watch_level, attacks.score),
      (1, 1, 5)
    );
  }

  #[test]
  fn exceptions_name_rules_paths_and_fields() {
    let except = "[[filters]]\nname = \"web\"\nexcept = [{ rule = 942100 }, { rule = \
                  \"942000-942999\", path = \"/a/*\" }, { rule = \"attack-sqli\", field = \
                  \"value.json.text\" }]";
    let config = load(except).expect("a config");
    let exceptions = &config.filters.first().expect("a filter").exceptions;
    let rules: Vec<_> = exceptions.iter().map(|one| one.rule.clone()).collect();
    assert_eq!(
      rules,
      [
        Some(RuleChoice::Numbers(942_100, 942_100)),
        Some(RuleChoice::Numbers(942_000, 942_999)),
        Some(RuleChoice::Named("attack-sqli".to_owned())),
      ]
    );
  }

  #[test]
  fn what_makes_no_sense_is_refused() {
    for (more, wanted) in [
      ("[[filters]]\nname = \"off\"", "can't be named off"),
      ("[[filters]]\nname = \"a\"\nmode = \"on\"", "watch or block"),
      (
        "[[filters]]\nname = \"a\"\nattacks = false",
        "looks for nothing",
      ),
      (
        "[[filters]]\nname = \"a\"\nlevel = 5",
        "level is from 1 to 4",
      ),
      (
        "[[filters]]\nname = \"a\"\nlevel = 2\nwatch_level = 1",
        "watch_level",
      ),
      (
        "[[filters]]\nname = \"a\"\nexcept = [{}]",
        "turn off everything",
      ),
      (
        "[[filters]]\nname = \"a\"\nexcept = [{ field = \"value.a'b\" }]",
        "a letter that it can't have",
      ),
      (
        "[[filters]]\nname = \"a\"\nexcept = [{ rule = \"5-3\" }]",
        "a rule is a number",
      ),
      (
        "[[filters]]\nname = \"a\"\nsettings = { \"x,y\" = 1 }",
        "is no name such as",
      ),
      (
        "[[bots]]\nname = \"a\"\nchallenge = false",
        "needs known bots",
      ),
      (
        "[[bots]]\nname = \"a\"\nknown = [{ name = \"g\", agent = \"g\" }]",
        "anybody can take its name",
      ),
      ("[[bots]]\nname = \"a\"\nwork_bits = 60", "work_bits"),
    ] {
      let error = load(more).err().unwrap_or_default();
      assert!(error.contains(wanted), "{more}: {error}");
    }
  }
}
