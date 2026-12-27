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
        .texts
        .get(*number)
        .map_or(Cow::Borrowed(""), |text| Cow::Borrowed(text.as_str())),
    };
    match self.parts.as_slice() {
      [only] => value(only),
      parts => Cow::Owned(parts.iter().map(value).collect()),
    }
  }

  /// The path and the query that this is, with its values. Only a `?` of the config, or one that
  /// belongs to the address of the request, starts the query. Everything else that a client brings
  /// along is encoded, so it can end neither a value nor the line that a server reads.
  ///
  /// `None` when a value has a `?` where only a path can be.
  #[must_use]
  pub fn fill_target(&self, facts: &impl Facts, found: &Found) -> Option<(String, Option<String>)> {
    let (mut path, mut query) = (String::new(), None::<String>);
    for part in &self.parts {
      let (text, may_start) = match part {
        Part::Text(text) => (Cow::Borrowed(text.as_str()), true),
        Part::Field(field) => {
          let value = facts.get(field).unwrap_or_default();
          let text = encode(&value, !field.is_of_address());
          (Cow::Owned(text), brings_query(field))
        }
        Part::Found(number) => {
          let value = found.texts.get(*number).map_or("", String::as_str);
          (Cow::Owned(encode(value, found.is_decoded)), false)
        }
      };
      match (&mut query, text.split_once('?')) {
        (Some(query), _) => query.push_str(&text),
        (None, None) => path.push_str(&text),
        (None, Some((end, start))) if may_start => {
          path.push_str(end);
          query = Some(start.to_owned());
        }
        (None, Some(_)) => return None,
      }
    }
    Some((path, query))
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
    self.text().contains('?') || self.fields().any(brings_query)
  }

  #[must_use]
  pub fn moment(&self) -> Moment {
    let last = self.fields().map(Field::moment).max();
    last.unwrap_or(Moment::Request)
  }
}

fn brings_query(field: &Field) -> bool {
  matches!(field, Field::WithQuery | Field::SentTarget)
}

/// A piece of an address keeps its own encoding, and only what can't be in one gets a new one. A
/// value that `is_decoded` loses everything that has a meaning there, except for slashes.
fn encode(text: &str, is_decoded: bool) -> String {
  let mut encoded = String::with_capacity(text.len());
  for letter in text.chars() {
    let is_good = if is_decoded {
      letter.is_ascii_alphanumeric() || "-._~/:@,".contains(letter)
    } else {
      !letter.is_ascii_control() && !matches!(letter, ' ' | '#')
    };
    if is_good {
      encoded.push(letter);
      continue;
    }
    for byte in letter.encode_utf8(&mut [0; 4]).bytes() {
      encoded.push('%');
      for half in [byte >> 4, byte & 15] {
        let digit = char::from_digit(u32::from(half), 16).unwrap_or('0');
        encoded.push(digit.to_ascii_uppercase());
      }
    }
  }
  encoded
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
  fn values_can_not_change_the_shape_of_an_address() {
    let facts = known(&[
      ("path", "/a%20b"),
      ("with_query", "?c=%26&d"),
      ("query.x", "1&y=2#? /%\r\né"),
      ("query.plain", "a/b.c-d"),
    ]);
    let none = Found::default();
    let query = |text: &str| Some(text.to_owned());
    for (text, wanted) in [
      ("/n${path}", Some(("/n/a%20b", None))),
      (
        "/n${path}${with_query}",
        Some(("/n/a%20b", query("c=%26&d"))),
      ),
      ("/n/${query.plain}", Some(("/n/a/b.c-d", None))),
      (
        "/n/${query.x}",
        Some(("/n/1%26y%3D2%23%3F%20/%25%0D%0A%C3%A9", None)),
      ),
      (
        "/n?x=${query.x}&z=${path}",
        Some(("/n", query("x=1%26y%3D2%23%3F%20/%25%0D%0A%C3%A9&z=/a%20b"))),
      ),
      ("/n?", Some(("/n", query("")))),
    ] {
      let template = Template::parse(text).expect(text);
      let wanted = wanted.map(|(path, query)| (path.to_owned(), query));
      assert_eq!(template.fill_target(&facts, &none), wanted, "{text}");
    }
    for (when, text, wanted) in [
      (
        "query.x ~ '(?s)^(.*) '",
        "/n/${1}",
        Some("/n/1%26y%3D2%23%3F"),
      ),
      ("path ~ '^/(.*)$'", "/n/${1}", Some("/n/a%20b")),
      ("with_query ~ '^(.*)$'", "/n${1}", None),
    ] {
      let mut found = Found::default();
      let when = Condition::parse(when).expect(when);
      assert!(when.holds(&facts, &mut found));
      let template = Template::parse(text).expect(text);
      let path = template.fill_target(&facts, &found).map(|(path, _)| path);
      assert_eq!(path.as_deref(), wanted, "{text}");
    }
  }

  #[test]
  fn refuses_values_that_do_not_exist() {
    for text in ["$", "$host", "${host", "${hots}", "${}"] {
      assert!(Template::parse(text).is_err(), "{text}");
    }
  }
}
