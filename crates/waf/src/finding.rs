use limentin_config::{FilterField, SECRETS};
use serde::Serialize;

/// The most of a value that a finding shows.
const SHOWN: usize = 80;
/// Whatever has one of these in its name is a secret.
const WORDS: [&str; 5] = ["password", "passwd", "passphrase", "secret", "token"];
const HIDDEN: &str = "***";

/// One thing that a rule found.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Finding {
  /// The number of a rule, or one of our own names, such as `api-body`.
  pub rule: String,
  pub reason: String,
  /// Where it was: `value.x`, `cookie.x` and `header.x` as in the config, else the name that the
  /// rules have for it.
  pub place: String,
  /// The start of what it found there. Values that may be secret are hidden.
  pub sample: String,
  /// Whether it counts, or is only for watching.
  pub counts: bool,
  #[serde(skip)]
  pub field: Option<FilterField>,
}

impl Finding {
  /// One of our own.
  pub fn own(rule: &str, reason: String, field: Option<FilterField>) -> Self {
    Self {
      rule: rule.to_owned(),
      reason,
      place: field.as_ref().map(FilterField::text).unwrap_or_default(),
      sample: String::new(),
      counts: true,
      field,
    }
  }
}

/// The name of the config for a variable of the rules, such as `ARGS:text`.
pub fn field_of(variable: &str) -> Option<FilterField> {
  let (kind, name) = variable.split_once(':')?;
  match kind {
    "ARGS" | "ARGS_GET" | "ARGS_POST" => Some(FilterField::Value(name.to_owned())),
    "REQUEST_COOKIES" => Some(FilterField::Cookie(name.to_owned())),
    "REQUEST_HEADERS" => Some(FilterField::Header(name.to_ascii_lowercase())),
    _ => None,
  }
}

/// What people may see of a value. A log lives longer than a session, and more people read it.
pub fn sample(variable: &str, value: &str, more_secrets: &[String]) -> String {
  let is_secret = |name: &str| {
    let mut names = SECRETS
      .into_iter()
      .chain(more_secrets.iter().map(String::as_str));
    let name = name.to_ascii_lowercase();
    // Forms ask for `password1` and `new_password`, or for `csrfmiddlewaretoken`.
    let has_word = |word| name.contains(word);
    names.any(|other| other.eq_ignore_ascii_case(&name)) || WORDS.into_iter().any(has_word)
  };
  // `json.user.password` and `user[password]` are passwords too.
  let has_secret = |name: &str| name.split(['.', '[', ']']).any(is_secret);
  let is_shown = match field_of(variable) {
    Some(FilterField::Cookie(_)) => false,
    Some(FilterField::Value(name) | FilterField::Header(name)) => {
      // An address has a query, and anything can be in that.
      !has_secret(&name) && name != "referer"
    }
    // The body, the query and the whole address have all values in them.
    None => {
      let kind = variable.split(':').next().unwrap_or_default();
      let is_name = kind.ends_with("_NAMES") || kind.starts_with("FILES");
      is_name
        || matches!(
          kind,
          "REQUEST_FILENAME" | "REQUEST_BASENAME" | "REQUEST_METHOD"
        )
    }
  };
  if !is_shown {
    return HIDDEN.to_owned();
  }
  let mut start: String = value.chars().take(SHOWN).collect();
  if start.len() < value.len() {
    start.push('…');
  }
  start
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn secrets_stay_out_of_findings() {
    for (variable, is_shown) in [
      ("ARGS:text", true),
      ("ARGS:password", false),
      ("ARGS:json.user.Password", false),
      ("ARGS:user[token]", false),
      ("ARGS:pin", false),
      ("ARGS:pinned", true),
      ("ARGS:new_Password2", false),
      ("ARGS:csrfmiddlewaretoken", false),
      ("REQUEST_COOKIES:theme", false),
      ("REQUEST_HEADERS:User-Agent", true),
      ("REQUEST_HEADERS:Authorization", false),
      ("REQUEST_HEADERS:Referer", false),
      ("REQUEST_FILENAME", true),
      ("ARGS_NAMES:x", true),
      ("REQUEST_BODY", false),
      ("QUERY_STRING", false),
      ("REQUEST_URI", false),
      ("RESPONSE_BODY", false),
    ] {
      let shown = sample(variable, "the value", &["pin".to_owned()]);
      assert_eq!(shown != HIDDEN, is_shown, "{variable}");
    }
  }

  #[test]
  fn long_values_are_cut_between_letters() {
    let shown = sample("ARGS:text", &"é".repeat(500), &[]);
    assert_eq!(shown.chars().count(), SHOWN + 1);
  }
}
