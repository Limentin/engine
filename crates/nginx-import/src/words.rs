//! Small things that many directives have: sizes, times, names and regular expressions.

use std::collections::HashSet;
use std::time::Duration;

use limentin_config::RegularExpression;

use crate::logic::{Logic, quote};

/// Names of our config, each used once: small letters, digits and dashes.
#[derive(Default)]
pub struct Names(HashSet<(&'static str, String)>);

impl Names {
  pub fn new_name(&mut self, kind: &'static str, text: &str) -> String {
    let name = as_name(text);
    let name = if name.is_empty() {
      kind.to_owned()
    } else {
      name
    };
    let mut number = 1;
    let mut unique = name.clone();
    while !self.0.insert((kind, unique.clone())) {
      number += 1;
      unique = format!("{name}-{number}");
    }
    unique
  }
}

/// `*.Shop_test` becomes `shop-test`.
pub fn as_name(text: &str) -> String {
  let words = text.split(|letter: char| !letter.is_ascii_alphanumeric());
  let words = words.filter(|word| !word.is_empty());
  let name = words.collect::<Vec<_>>().join("-").to_ascii_lowercase();
  let name: String = name.chars().take(50).collect();
  name.trim_matches('-').to_owned()
}

/// `10m` in bytes.
pub fn size(text: &str) -> Result<u64, String> {
  let wrong = || format!("{text:?} is no size");
  let end = text.find(|letter: char| !letter.is_ascii_digit());
  let (number, unit) = text.split_at(end.unwrap_or(text.len()));
  let number: u64 = number.parse().map_err(|_| wrong())?;
  let unit = match unit.to_ascii_lowercase().as_str() {
    "" => 1,
    "k" => 1 << 10,
    "m" => 1 << 20,
    "g" => 1 << 30,
    _ => return Err(wrong()),
  };
  number.checked_mul(unit).ok_or_else(wrong)
}

/// `1h30m`, or seconds without a unit.
pub fn time(text: &str) -> Result<Duration, String> {
  let wrong = || format!("{text:?} is no time");
  let mut rest = text;
  let mut whole = Duration::ZERO;
  while !rest.is_empty() {
    let end = rest.find(|letter: char| !letter.is_ascii_digit());
    let (number, after) = rest.split_at(end.unwrap_or(rest.len()));
    let number: u64 = number.parse().map_err(|_| wrong())?;
    let units = [
      ("ms", 1),
      ("s", 1000),
      ("m", 60_000),
      ("h", 3_600_000),
      ("d", 86_400_000),
      ("w", 604_800_000),
      ("M", 2_592_000_000),
      ("y", 31_536_000_000),
    ];
    let unit = units
      .iter()
      .find_map(|(unit, length)| Some((after.strip_prefix(unit)?, *length)));
    let (after, length) = match unit {
      Some(found) => found,
      None if after.is_empty() => ("", 1000),
      None => return Err(wrong()),
    };
    whole += Duration::from_millis(number.checked_mul(length).ok_or_else(wrong)?);
    rest = after.trim_start();
  }
  Ok(whole)
}

/// Whole seconds, at least one.
pub fn seconds(time: Duration) -> u64 {
  time
    .as_millis()
    .div_ceil(1000)
    .try_into()
    .unwrap_or(u64::MAX)
    .max(1)
}

/// A regular expression in our words, and the names of its brackets, from the first one on.
pub fn regex(text: &str, ignore_case: bool) -> Result<(String, Vec<String>), String> {
  let ours = match ignore_case {
    true => format!("(?i){text}"),
    false => text.to_owned(),
  };
  let has = |parts: &[&str]| parts.iter().any(|part| text.contains(part));
  RegularExpression::parse(&ours).map_err(|error| {
    if has(&["(?=", "(?!", "(?<=", "(?<!"]) {
      "a regular expression can't look ahead or behind here. Its time has a limit instead, \
       whatever a client sends"
        .to_owned()
    } else {
      let error = error.to_string();
      let last = error.lines().last().unwrap_or(&error);
      format!(
        "the regular expression isn't one here: {}",
        last.trim_start_matches("error: ")
      )
    }
  })?;
  Ok((ours, brackets(text)))
}

/// A regular expression that may look ahead right at its beginning, such as `^/(?!api/).`: then it
/// becomes several that don't.
#[derive(Debug)]
pub struct Pattern {
  pub text: String,
  /// Of its brackets, from the first one on.
  pub names: Vec<String>,
  /// What may not fit, or has to fit too.
  pub ahead: Vec<Ahead>,
}

#[derive(Debug)]
pub struct Ahead {
  pub is_not: bool,
  pub text: String,
}

impl Pattern {
  pub fn new(text: &str, ignore_case: bool) -> Result<Self, String> {
    let why = match regex(text, ignore_case) {
      Ok((text, names)) => {
        return Ok(Self {
          text,
          names,
          ahead: Vec::new(),
        });
      }
      Err(why) => why,
    };
    if let Some(whole) = without_ahead(text) {
      let (text, names) = regex(&whole, ignore_case).map_err(|_| why)?;
      return Ok(Self {
        text,
        names,
        ahead: Vec::new(),
      });
    }
    let mut rest = text.to_owned();
    let mut ahead = Vec::new();
    let mut inner = Vec::new();
    while let Some((one, others)) = split_ahead(&rest) {
      let (text, names) = regex(&one.text, ignore_case)?;
      ahead.push(Ahead { text, ..one });
      inner.extend(names);
      rest = others;
    }
    let (text, names) = regex(&rest, ignore_case).map_err(|_| why.clone())?;
    // Their brackets count for NGINX, and here they would have other numbers.
    if !names.is_empty() && !inner.is_empty() {
      return Err(why);
    }
    Ok(Self { text, names, ahead })
  }

  /// Whether a field fits. What the brackets find comes from the last test.
  pub fn test(&self, field: &str) -> Logic {
    let test = |text: &str| Logic::Test(format!("{field} ~ {}", quote(text)));
    let ahead = self.ahead.iter().map(|one| match one.is_not {
      true => test(&one.text).not(),
      false => test(&one.text),
    });
    ahead.fold(Logic::Always, Logic::and).and(test(&self.text))
  }

  pub fn is_in(&self, value: &str) -> bool {
    let fits = |text: &str| RegularExpression::parse(text).is_ok_and(|text| text.is_in(value));
    fits(&self.text) && self.ahead.iter().all(|one| fits(&one.text) != one.is_not)
  }
}

/// `^/(?!api/).` as `^/(?:api/)` and `^/.`. That is only the same when all before it is plain text.
fn split_ahead(text: &str) -> Option<(Ahead, String)> {
  let at = ["(?!", "(?="]
    .iter()
    .filter_map(|sign| text.find(sign))
    .min()?;
  let (before, after) = text.split_at_checked(at)?;
  let mut plain = before.strip_prefix('^')?.chars();
  while let Some(letter) = plain.next() {
    let is_plain = match letter {
      '\\' => plain
        .next()
        .is_some_and(|next| !next.is_ascii_alphanumeric()),
      _ => !".+*?()|[]{}^$".contains(letter),
    };
    if !is_plain {
      return None;
    }
  }
  let is_not = after.starts_with("(?!");
  let after = after.get(3..)?;
  let (mut depth, mut end, mut is_choice) = (0_u32, None, false);
  for (at, letter) in outside_of_classes(after) {
    match letter {
      '(' => depth += 1,
      ')' if depth == 0 && end.is_none() => end = Some(at),
      ')' => depth = depth.saturating_sub(1),
      '|' if depth == 0 && end.is_some() => is_choice = true,
      _ => {}
    }
  }
  let (inside, rest) = after.split_at_checked(end?)?;
  let rest = rest.strip_prefix(')')?;
  if is_choice || rest.starts_with(['*', '+', '?', '{']) {
    return None;
  }
  let text = format!("{before}(?:{inside})");
  Some((Ahead { is_not, text }, format!("{before}{rest}")))
}

/// `/\.(?!git)` as `/\.(?:$|[^g]|g(?:$|[^i]|i(?:$|[^t])))`: when nothing follows, and only plain
/// words are left out, all other texts can be written.
fn without_ahead(text: &str) -> Option<String> {
  let (before, after) = text.split_once("(?!")?;
  let words = after.strip_suffix(')')?;
  if before.starts_with('^') || before.contains("(?") || words.len() > 200 {
    return None;
  }
  let words = words
    .replace("\\/", "/")
    .replace("\\.", ".")
    .replace("\\-", "-");
  let is_plain = |letter: char| letter.is_ascii_alphanumeric() || "/-_|".contains(letter);
  if !words.chars().all(is_plain) {
    return None;
  }
  let words: Vec<&str> = words.split('|').collect();
  Some(format!("{before}{}", all_but(&words)?))
}

/// What begins with none of these words. `None` if one of them is empty, as all begin with it.
fn all_but(words: &[&str]) -> Option<String> {
  let mut firsts: Vec<char> = Vec::new();
  for word in words {
    let first = word.chars().next()?;
    if !firsts.contains(&first) {
      firsts.push(first);
    }
  }
  let letters: String = firsts
    .iter()
    .map(|first| plain_in_regex(&first.to_string()))
    .collect();
  let mut all = format!("(?:$|[^{}]", letters.replace('-', "\\-"));
  for first in firsts {
    let rests: Vec<&str> = words
      .iter()
      .filter_map(|word| word.strip_prefix(first))
      .collect();
    if let Some(others) = all_but(&rests) {
      all.push_str(&format!("|{}{others}", plain_in_regex(&first.to_string())));
    }
  }
  all.push(')');
  Some(all)
}

/// The letters of a regular expression with a meaning, and where they are.
fn outside_of_classes(text: &str) -> impl Iterator<Item = (usize, char)> {
  let (mut is_class, mut is_escaped) = (false, false);
  text.char_indices().filter(move |(_, letter)| {
    if is_escaped {
      is_escaped = false;
      return false;
    }
    match letter {
      '\\' => is_escaped = true,
      '[' if !is_class => is_class = true,
      ']' if is_class => is_class = false,
      _ => return !is_class,
    }
    false
  })
}

fn brackets(text: &str) -> Vec<String> {
  let mut names = Vec::new();
  for (at, letter) in outside_of_classes(text) {
    let rest = text.get(at + 1..).unwrap_or_default();
    if letter != '(' {
      continue;
    }
    if !rest.starts_with('?') {
      names.push(String::new());
    } else if let Some(name) = rest.strip_prefix("?<").or_else(|| rest.strip_prefix("?P<"))
      && let Some((name, _)) = name.split_once('>')
    {
      names.push(name.to_owned());
    }
  }
  names
}

/// A text as it is, in a regular expression.
pub fn plain_in_regex(text: &str) -> String {
  let mut escaped = String::new();
  for letter in text.chars() {
    if "\\.+*?()|[]{}^$".contains(letter) {
      escaped.push('\\');
    }
    escaped.push(letter);
  }
  escaped
}

/// A path in the way in which requests are compared: what isn't plain has its number.
pub fn path(text: &str) -> String {
  let mut path = String::new();
  let bytes = text.as_bytes();
  for (at, byte) in bytes.iter().enumerate() {
    let is_code = |from: usize| {
      let code = bytes.get(from + 1..from + 3);
      code.is_some_and(|code| code.iter().all(u8::is_ascii_hexdigit))
    };
    let is_plain = byte.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(byte);
    if is_plain || (*byte == b'%' && is_code(at)) {
      path.push(char::from(*byte));
    } else {
      path.push_str(&format!("%{byte:02X}"));
    }
  }
  path
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn names_are_valid_and_used_once() {
    let mut names = Names::default();
    assert_eq!(names.new_name("pool", "App_v2.Example"), "app-v2-example");
    assert_eq!(names.new_name("pool", "app-v2-example"), "app-v2-example-2");
    assert_eq!(names.new_name("cache", "app-v2-example"), "app-v2-example");
    assert_eq!(names.new_name("pool", "_"), "pool");
  }

  #[test]
  fn sizes_and_times_have_units() {
    assert_eq!(size("0"), Ok(0));
    assert_eq!(size("8k"), Ok(8192));
    assert_eq!(size("2M"), Ok(2 << 20));
    assert!(size("x").is_err() && size("1x").is_err() && size("99999999999999999999").is_err());
    assert_eq!(time("30"), Ok(Duration::from_secs(30)));
    assert_eq!(time("1h30m"), Ok(Duration::from_secs(5400)));
    assert_eq!(time("500ms"), Ok(Duration::from_millis(500)));
    assert_eq!(time("1M"), Ok(Duration::from_secs(2_592_000)));
    assert!(time("x").is_err() && time("5q").is_err());
    assert_eq!(seconds(Duration::from_millis(1500)), 2);
    assert_eq!(seconds(Duration::ZERO), 1);
  }

  #[test]
  fn regular_expressions_keep_the_names_of_their_brackets() {
    let (text, names) = regex(r"^/(?<user>\w+)/(a|b)[(]\(", true).expect("one");
    assert_eq!(text, r"(?i)^/(?<user>\w+)/(a|b)[(]\(");
    assert_eq!(names, ["user", ""]);
    let error = regex("^/(?!api)", false).expect_err("no look-ahead");
    assert!(error.contains("can't look ahead"), "{error}");
    assert!(regex("(a", false).is_err());
  }

  #[test]
  fn paths_are_written_as_requests_have_them() {
    assert_eq!(path("/a b/é%20"), "/a%20b/%C3%A9%20");
    assert_eq!(path("/a%zz"), "/a%25zz");
    assert_eq!(plain_in_regex("/a.b"), "/a\\.b");
  }

  #[test]
  fn a_look_ahead_is_written_without_one() {
    let pattern = |text: &str| Pattern::new(text, false).expect(text);
    let fits = |text: &str, all: &[&str], none: &[&str]| {
      let pattern = pattern(text);
      for path in all {
        assert!(pattern.is_in(path), "{text} {path}");
      }
      for path in none {
        assert!(!pattern.is_in(path), "{text} {path}");
      }
    };
    fits(
      "^/(?!api/|x(y)?z).",
      &["/a", "/apix", "/xy"],
      &["/", "/api/", "/xz", "/xyz"],
    );
    fits("^/a(?=[)(]|b).b", &["/a(b", "/abb"], &["/ab", "/acb"]);
    fits("^/(?!a)(?!b).", &["/c"], &["/a", "/b"]);
    // Not at the beginning: here every place counts, and one of them is enough.
    fits(
      r"/\.(?!well-known\/)",
      &["/.git", "/.", "/.well-known/.git", "/.w"],
      &["/.well-known/a", "/a"],
    );
    fits(r"\.(?!a|ab|c-)", &["x.b", "x."], &["x.a", "x.c-"]);
    assert_eq!(pattern("^/(?!a)(b)").names.len(), 1);
    for other in [
      "(?<!a)b",
      "^/.*(?!a)b",
      "^/(?!a)b|c",
      "^/(?!(a))(b)",
      "^/(?!a)*",
      "((?!a).)*",
      "^/(?!a",
    ] {
      assert!(Pattern::new(other, false).is_err(), "{other}");
    }
  }
}
