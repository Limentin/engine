//! Conditions in the language of our rules, put together without needless brackets.

/// When something holds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Logic {
  Always,
  Never,
  /// One test, such as `method == 'GET'`.
  Test(String),
  Not(Box<Logic>),
  All(Vec<Logic>),
  Any(Vec<Logic>),
}

impl Logic {
  pub fn test(text: impl Into<String>) -> Self {
    Self::Test(text.into())
  }

  /// Whether a field has one of these values.
  pub fn one_of(field: &str, values: &[String]) -> Self {
    match values {
      [] => Self::Never,
      [only] => Self::Test(format!("{field} == {}", quote(only))),
      many => {
        let many: Vec<String> = many.iter().map(|value| quote(value)).collect();
        Self::Test(format!("{field} in [{}]", many.join(", ")))
      }
    }
  }

  /// The same for numbers, such as statuses.
  pub fn one_number_of(field: &str, values: &[u16]) -> Self {
    let texts: Vec<String> = values.iter().map(u16::to_string).collect();
    match texts.as_slice() {
      [] => Self::Never,
      [only] => Self::Test(format!("{field} == {only}")),
      many => Self::Test(format!("{field} in [{}]", many.join(", "))),
    }
  }

  pub fn not(self) -> Self {
    match self {
      Self::Always => Self::Never,
      Self::Never => Self::Always,
      Self::Not(inner) => *inner,
      Self::Any(any) => any.into_iter().map(Self::not).fold(Self::Always, Self::and),
      other => Self::Not(Box::new(other)),
    }
  }

  pub fn and(self, other: Self) -> Self {
    match (self, other) {
      (Self::Never, _) | (_, Self::Never) => Self::Never,
      (Self::Always, one) | (one, Self::Always) => one,
      (one, other) if one == other => one,
      (Self::All(mut all), Self::All(more)) => {
        all.extend(more);
        Self::All(all)
      }
      (Self::All(mut all), one) => {
        all.push(one);
        Self::All(all)
      }
      (one, Self::All(more)) => {
        let mut all = vec![one];
        all.extend(more);
        Self::All(all)
      }
      (one, other) => Self::All(vec![one, other]),
    }
  }

  pub fn or(self, other: Self) -> Self {
    match (self, other) {
      (Self::Always, _) | (_, Self::Always) => Self::Always,
      (Self::Never, one) | (one, Self::Never) => one,
      (one, other) if one == other => one,
      (Self::Any(mut any), one) => {
        any.push(one);
        Self::Any(any)
      }
      (one, other) => Self::Any(vec![one, other]),
    }
  }

  /// The text for `when`. `None` if it always holds. Whoever writes a rule leaves out what never
  /// holds before.
  pub fn when(&self) -> Option<String> {
    match self {
      Self::Always => None,
      other => Some(other.show()),
    }
  }

  fn show(&self) -> String {
    let inside = |logic: &Self| match logic {
      Self::All(_) | Self::Any(_) => format!("({})", logic.show()),
      other => other.show(),
    };
    let join = |all: &[Self], sign: &str| all.iter().map(inside).collect::<Vec<_>>().join(sign);
    match self {
      // The language has no words for these two. No request is without a method.
      Self::Always => "method".to_owned(),
      Self::Never => "!method".to_owned(),
      Self::Test(text) => text.clone(),
      Self::Not(inner) => match &**inner {
        Self::Test(text) => negate(text),
        other => format!("!{}", inside(other)),
      },
      Self::All(all) => join(all, " && "),
      Self::Any(any) => join(any, " || "),
    }
  }
}

/// The opposite of one test, in the form that people would write.
fn negate(test: &str) -> String {
  let mut words = test.splitn(3, ' ');
  match (words.next(), words.next(), words.next()) {
    (Some(field), Some("=="), Some(value)) => format!("{field} != {value}"),
    (Some(field), Some("!="), Some(value)) => format!("{field} == {value}"),
    (Some(field), Some("~"), Some(value)) => format!("{field} !~ {value}"),
    (Some(field), Some("!~"), Some(value)) => format!("{field} ~ {value}"),
    (Some(field), Some("in"), Some(value)) => format!("{field} not in {value}"),
    (Some(field), None, None) => format!("!{field}"),
    _ => format!("!({test})"),
  }
}

/// A text in a condition.
pub fn quote(text: &str) -> String {
  if !text.contains('\'') {
    format!("'{text}'")
  } else if !text.contains('"') {
    format!("\"{text}\"")
  } else {
    format!("'{}'", text.replace('\'', "\\'"))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn conditions_read_like_somebody_wrote_them() {
    let test = |text: &str| Logic::test(text);
    let show = |logic: Logic| logic.when().unwrap_or_default();
    assert_eq!(show(Logic::Always.and(test("a"))), "a");
    assert_eq!(show(test("a").and(test("a"))), "a");
    assert_eq!(
      show(test("a").or(test("b")).and(test("c"))),
      "(a || b) && c"
    );
    assert_eq!(show(test("a").and(test("b")).not()), "!(a && b)");
    assert_eq!(show(test("a == 'x == y'").not()), "a != 'x == y'");
    assert_eq!(show(test("a ~ 'x'").not()), "a !~ 'x'");
    assert_eq!(show(test("a in [1, 2]").not()), "a not in [1, 2]");
    assert_eq!(show(test("a").not()), "!a");
    assert_eq!(show(test("a < 4").not()), "!(a < 4)");
    assert_eq!(test("a").not().not(), test("a"));
    assert_eq!(Logic::Always.when(), None);
    assert_eq!(Logic::Never.or(test("a")).and(Logic::Never), Logic::Never);
    assert_eq!(
      show(Logic::one_of("host", &["a'b".to_owned()])),
      "host == \"a'b\""
    );
    assert_eq!(
      show(Logic::one_number_of("status", &[1, 2])),
      "status in [1, 2]"
    );
  }

  #[test]
  fn every_form_is_valid_in_our_language() {
    for text in [
      "host == 'a'",
      "host ~ 'a'",
      "client in ['10.0.0.0/8']",
      "table.x",
      "status < 400",
    ] {
      let test = Logic::test(text);
      for logic in [
        test.clone(),
        test.clone().not(),
        test.clone().and(Logic::test("query")).not(),
      ] {
        let text = logic.when().expect("a condition");
        limentin_config::Condition::parse(&text).expect(&text);
      }
    }
  }
}
