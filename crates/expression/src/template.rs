use std::borrow::Cow;

use crate::{ExpressionError, Facts, Field, Found, Moment, wrong};

/// A text with values in it: `/new/${1}?from=${host}`. `${1}` is what the first brackets of the
/// condition's regular expression caught, and `$$` is a dollar.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Template {
  text: String,
  parts: Vec<Part>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Part {
  Text(String),
  Field(Field),
  Found(usize),
}

impl Template {
  /// # Errors
  /// Says which value doesn't exist.
  pub fn parse(text: &str) -> Result<Self, ExpressionError> {
    let mut parts = Vec::new();
    let mut plain = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('$') {
      plain.push_str(before);
      if let Some(after) = after.strip_prefix('$') {
        plain.push('$');
        rest = after;
        continue;
      }
      let inner = after
        .strip_prefix('{')
        .and_then(|after| after.split_once('}'));
      let Some((name, after)) = inner else {
        return wrong(format!(
          "{text:?}: after $ comes a value such as ${{host}}, or another $"
        ));
      };
      if !plain.is_empty() {
        parts.push(Part::Text(std::mem::take(&mut plain)));
      }
      parts.push(match name.parse() {
        Ok(number) => Part::Found(number),
        Err(_) => Part::Field(Field::parse(name)?),
      });
      rest = after;
    }
    plain.push_str(rest);
    if !plain.is_empty() {
      parts.push(Part::Text(plain));
    }
    Ok(Self {
      text: text.to_owned(),
      parts,
    })
  }

  /// The text with its values. What doesn't exist is empty.
  #[must_use]
  pub fn fill<'a>(&'a self, facts: &'a impl Facts, found: &'a Found) -> Cow<'a, str> {
    let value = |part: &'a Part| match part {
      Part::Text(text) => Cow::Borrowed(text.as_str()),
      Part::Field(field) => facts.get(field).unwrap_or_default(),
      Part::Found(number) => found
        .0
        .get(*number)
        .map_or(Cow::Borrowed(""), |text| Cow::Borrowed(text.as_str())),
    };
    match self.parts.as_slice() {
      [only] => value(only),
      parts => Cow::Owned(parts.iter().map(value).collect()),
    }
  }

  /// As it was written.
  #[must_use]
  pub fn text(&self) -> &str {
    &self.text
  }

  /// All of it, if nothing in it depends on a request.
  #[must_use]
  pub fn as_fixed(&self) -> Option<&str> {
    let is_fixed = self.fields().next().is_none() && !self.uses_found();
    is_fixed.then(|| self.text())
  }

  /// The value that this is, if there is nothing around it.
  #[must_use]
  pub fn only_field(&self) -> Option<&Field> {
    match self.parts.as_slice() {
      [Part::Field(field)] => Some(field),
      _ => None,
    }
  }

  pub fn fields(&self) -> impl Iterator<Item = &Field> {
    self.parts.iter().filter_map(|part| match part {
      Part::Field(field) => Some(field),
      _ => None,
    })
  }

  /// Whether it needs what a condition caught.
  #[must_use]
  pub fn uses_found(&self) -> bool {
    self.parts.iter().any(|part| matches!(part, Part::Found(_)))
  }

  /// Whether a `?` in it starts a query. One in any other value doesn't.
  #[must_use]
  pub fn has_query(&self) -> bool {
    let brings_one = |field: &Field| matches!(field, Field::WithQuery | Field::SentTarget);
    self.text().contains('?') || self.fields().any(brings_one)
  }

  #[must_use]
  pub fn moment(&self) -> Moment {
    let last = self.fields().map(Field::moment).max();
    last.unwrap_or(Moment::Request)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::Condition;
  use crate::condition::tests::known;

  #[test]
  fn fills_in_values_and_what_was_found() {
    let facts = known(&[("host", "a.com"), ("path", "/old/x/y")]);
    let mut found = Found::default();
    let condition = Condition::parse("path ~ '^/old/([a-z])/(.*)$'").expect("a condition");
    assert!(condition.holds(&facts, &mut found));
    for (text, wanted) in [
      ("", ""),
      ("plain", "plain"),
      ("${host}", "a.com"),
      (
        "https://${host}/${2}/${1}?a=${header.x}${9}",
        "https://a.com/y/x?a=",
      ),
      ("$${host} costs 5$$", "${host} costs 5$"),
    ] {
      let template = Template::parse(text).expect(text);
      assert_eq!(template.fill(&facts, &found), wanted, "{text}");
    }
  }

  #[test]
  fn refuses_values_that_do_not_exist() {
    for text in ["$", "$host", "${host", "${hots}", "${}"] {
      assert!(Template::parse(text).is_err(), "{text}");
    }
  }
}
