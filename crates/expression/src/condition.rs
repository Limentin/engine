use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;

use regex::Regex;

use crate::parse::parse;
use crate::{ExpressionError, Facts, Field, Found, Moment, Network};

/// Something about a request that is true or not.
#[derive(Clone)]
pub struct Condition {
  text: String,
  pub(crate) test: Test,
}

#[derive(Clone)]
pub(crate) enum Test {
  All(Vec<Test>),
  Any(Vec<Test>),
  Not(Box<Test>),
  /// It is there and not empty.
  Has(Field),
  Is(Field, String),
  OneOf(Field, Vec<String>),
  Within(Field, Vec<Network>),
  StartsWith(Field, String),
  EndsWith(Field, String),
  Contains(Field, String),
  Matches(Field, Regex),
  Number(Field, Order, f64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Order {
  Less,
  LessOrSame,
  More,
  MoreOrSame,
}

impl Condition {
  /// # Errors
  /// Says what is wrong and where.
  pub fn parse(text: &str) -> Result<Self, ExpressionError> {
    Ok(Self {
      text: text.to_owned(),
      test: parse(text)?,
    })
  }

  /// Whether it is true. If a regular expression matched on the way, `found` holds what its
  /// brackets caught.
  #[must_use]
  pub fn holds(&self, facts: &impl Facts, found: &mut Found) -> bool {
    self.test.holds(facts, found)
  }

  /// The answer without the body of the request, if that is enough. It spares a gateway from
  /// waiting for bodies that no rule needs.
  #[must_use]
  pub fn holds_without_body(&self, facts: &impl Facts) -> Option<bool> {
    self.test.holds_without_body(facts)
  }

  /// As it was written.
  #[must_use]
  pub fn text(&self) -> &str {
    &self.text
  }

  pub fn fields(&self) -> impl Iterator<Item = &Field> {
    let mut all = Vec::new();
    self.test.collect(&mut all);
    all.into_iter()
  }

  /// When all that it asks for is known.
  #[must_use]
  pub fn moment(&self) -> Moment {
    let last = self.fields().map(Field::moment).max();
    last.unwrap_or(Moment::Request)
  }
}

impl fmt::Debug for Condition {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("Condition").field(&self.text).finish()
  }
}

impl PartialEq for Condition {
  fn eq(&self, other: &Self) -> bool {
    self.text == other.text
  }
}

impl Eq for Condition {}

impl Test {
  fn holds(&self, facts: &impl Facts, found: &mut Found) -> bool {
    let value = |field| facts.get(field).unwrap_or(Cow::Borrowed(""));
    match self {
      Self::All(tests) => tests.iter().all(|test| test.holds(facts, found)),
      Self::Any(tests) => tests.iter().any(|test| test.holds(facts, found)),
      Self::Not(test) => !test.holds(facts, found),
      Self::Has(field) => !value(field).is_empty(),
      Self::Is(field, text) => value(field) == text.as_str(),
      Self::OneOf(field, texts) => {
        let value = value(field);
        texts.iter().any(|text| *text == value)
      }
      Self::Within(field, networks) => value(field)
        .parse::<IpAddr>()
        .is_ok_and(|address| networks.iter().any(|network| network.contains(address))),
      Self::StartsWith(field, text) => value(field).starts_with(text.as_str()),
      Self::EndsWith(field, text) => value(field).ends_with(text.as_str()),
      Self::Contains(field, text) => value(field).contains(text.as_str()),
      Self::Matches(field, regex) => {
        let value = value(field);
        if regex.captures_len() == 1 {
          return regex.is_match(&value);
        }
        let Some(caught) = regex.captures(&value) else {
          return false;
        };
        found.is_decoded = !field.is_of_address();
        found.texts = caught
          .iter()
          .map(|part| part.map_or_else(String::new, |part| part.as_str().to_owned()))
          .collect();
        true
      }
      Self::Number(field, order, limit) => {
        let Ok(value) = value(field).parse::<f64>() else {
          // What is no number is neither less nor more.
          return false;
        };
        match order {
          Order::Less => value < *limit,
          Order::LessOrSame => value <= *limit,
          Order::More => value > *limit,
          Order::MoreOrSame => value >= *limit,
        }
      }
    }
  }

  fn holds_without_body(&self, facts: &impl Facts) -> Option<bool> {
    let one_is = |tests: &[Self], wanted: bool| {
      let mut is_known = true;
      for test in tests {
        match test.holds_without_body(facts) {
          Some(result) if result == wanted => return Some(wanted),
          Some(_) => {}
          None => is_known = false,
        }
      }
      is_known.then_some(!wanted)
    };
    match self {
      Self::All(tests) => one_is(tests, false),
      Self::Any(tests) => one_is(tests, true),
      Self::Not(test) => test.holds_without_body(facts).map(|result| !result),
      other => {
        let mut fields = Vec::new();
        other.collect(&mut fields);
        let needs_body = fields.iter().any(|field| field.moment() == Moment::Body);
        (!needs_body).then(|| other.holds(facts, &mut Found::default()))
      }
    }
  }

  fn collect<'a>(&'a self, all: &mut Vec<&'a Field>) {
    match self {
      Self::All(tests) | Self::Any(tests) => tests.iter().for_each(|test| test.collect(all)),
      Self::Not(test) => test.collect(all),
      Self::Has(field)
      | Self::Is(field, _)
      | Self::OneOf(field, _)
      | Self::Within(field, _)
      | Self::StartsWith(field, _)
      | Self::EndsWith(field, _)
      | Self::Contains(field, _)
      | Self::Matches(field, _)
      | Self::Number(field, _, _) => all.push(field),
    }
  }
}

#[cfg(test)]
pub(crate) mod tests {
  use std::collections::HashMap;

  use super::*;

  pub struct Known(pub HashMap<Field, String>);

  impl Facts for Known {
    fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
      self.0.get(field).map(|text| Cow::Borrowed(text.as_str()))
    }
  }

  pub fn known(facts: &[(&str, &str)]) -> Known {
    let fact = |(name, value): &(&str, &str)| {
      let field = Field::parse(name).expect("a field");
      (field, (*value).to_owned())
    };
    Known(facts.iter().map(fact).collect())
  }

  #[test]
  fn says_when_the_body_does_not_matter() {
    let facts = known(&[("method", "POST")]);
    for (text, wanted) in [
      ("method == 'GET' && json.a == '1'", Some(false)),
      ("method == 'POST' && json.a == '1'", None),
      ("json.a == '1' && method == 'GET'", Some(false)),
      ("method == 'POST' || json.a == '1'", Some(true)),
      ("method == 'GET' || json.a == '1'", None),
      ("not (method == 'POST' || json.a == '1')", Some(false)),
      ("not json.a", None),
      ("method == 'POST'", Some(true)),
    ] {
      let condition = Condition::parse(text).expect(text);
      assert_eq!(condition.holds_without_body(&facts), wanted, "{text}");
    }
  }

  #[test]
  fn answers_what_was_asked() {
    let facts = known(&[
      ("method", "POST"),
      ("path", "/api/users/7"),
      ("client", "10.1.2.3"),
      ("header.x-size", "1200"),
      ("status", "404"),
      ("query.q", "it's \"here\""),
    ]);
    for (text, wanted) in [
      ("method == \"POST\"", true),
      ("method == 'GET'", false),
      ("method != 'GET' and path starts_with '/api/'", true),
      ("method == 'GET' || path ends_with '/7'", true),
      (
        "method == 'GET' || method == 'POST' && status == 200",
        false,
      ),
      (
        "(method == 'GET' || method == 'POST') && status == 404",
        true,
      ),
      ("!(method in ['GET', 'HEAD'])", true),
      ("method not in ['GET', 'POST']", false),
      ("client in ['10.0.0.0/8', '::1']", true),
      ("client == '10.1.2.4'", false),
      ("header.X-Size > 1000 and header.x-size <= 1200", true),
      ("header.x-size < 1000", false),
      ("header.missing", false),
      ("not header.missing", true),
      ("header.missing == ''", true),
      ("header.missing < 5", false),
      ("path contains 'users'", true),
      ("path ~ '^/api/[a-z]+/\\d$'", true),
      ("path !~ '^/api'", false),
      ("query.q == \"it's \\\"here\\\"\"", true),
      ("status >= 400 && status < 500", true),
    ] {
      let condition = Condition::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"));
      assert_eq!(
        condition.holds(&facts, &mut Found::default()),
        wanted,
        "{text}"
      );
    }
  }

  #[test]
  fn refuses_what_it_can_not_understand() {
    for (text, words) in [
      ("", "ends too early"),
      ("method ==", "ends too early"),
      ("method = 'GET'", "=="),
      ("methods == 'GET'", "there is no \"methods\""),
      ("method == 'GET", "isn't closed"),
      ("method == 'GET' path", "expected and, or"),
      ("path matches '^/a'", "There are ==, !=, ~"),
      ("(method == 'GET'", "expected )"),
      ("path ~ '('", "regular expression"),
      ("path ~ 5", "a text in quotes"),
      ("status > 'many'", "a number"),
      ("client in ['10.0.0.1/8']", "address"),
      ("dns.client in ['10.0.0.1/8']", "address"),
      ("client in []", "at least one"),
      ("header.", "a name after the dot"),
      ("method & path", "'&'"),
    ] {
      let error = Condition::parse(text).expect_err(text).to_string();
      assert!(error.contains(words), "{text}: {error}");
    }
    let deep = format!("{}method{}", "(".repeat(5000), ")".repeat(5000));
    assert!(
      Condition::parse(&deep).is_err(),
      "never deeper than the stack"
    );
    assert!(Condition::parse(&"!".repeat(5000)).is_err());
  }

  #[test]
  fn knows_when_it_can_be_asked() {
    let moment = |text| Condition::parse(text).expect("a condition").moment();
    assert_eq!(moment("method == 'GET'"), Moment::Request);
    assert_eq!(moment("json.user.id == 7 || method == 'GET'"), Moment::Body);
    assert_eq!(moment("json.user.id == 7 && status == 200"), Moment::Answer);
  }
}
