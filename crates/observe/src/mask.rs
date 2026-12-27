use std::borrow::Cow;

use limentin_expression::{Facts, Field};

const HIDDEN: &str = "***";

/// The facts for a log. Values whose name is on the list are hidden: a log lives longer than a
/// session, and more people read it.
pub struct Mask<'a, F> {
  pub facts: &'a F,
  pub names: &'a [String],
  /// Makes what a client sent safe for a line of text, so that it can't look like another line.
  pub escape: bool,
}

impl<F: Facts> Facts for Mask<'_, F> {
  fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
    let value = self.facts.get(field)?;
    let value = match field {
      Field::Header(name) | Field::AnswerHeader(name) => match mask_header(name, self.names) {
        true => Cow::Borrowed(HIDDEN),
        // It has the address with its query in it.
        false if name == "referer" => match mask_address(&value, self.names) {
          Cow::Owned(masked) => Cow::Owned(masked),
          Cow::Borrowed(_) => value,
        },
        false => value,
      },
      Field::Cookie(_) => Cow::Borrowed(HIDDEN),
      Field::QueryValue(name) if is_hidden(name, self.names) => Cow::Borrowed(HIDDEN),
      Field::Query => match mask_query(&value, self.names) {
        Cow::Owned(masked) => Cow::Owned(masked),
        Cow::Borrowed(_) => value,
      },
      Field::WithQuery | Field::AndQuery | Field::SentTarget => {
        match mask_address(&value, self.names) {
          Cow::Owned(masked) => Cow::Owned(masked),
          Cow::Borrowed(_) => value,
        }
      }
      _ => value,
    };
    if self.escape && value.contains(|letter: char| letter.is_control() || "\"\\".contains(letter))
    {
      return Some(Cow::Owned(value.escape_debug().to_string()));
    }
    Some(value)
  }
}

fn is_hidden(name: &str, names: &[String]) -> bool {
  names.iter().any(|other| other.eq_ignore_ascii_case(name))
}

/// Whether nobody should read the value of a header.
#[must_use]
pub fn mask_header(name: &str, names: &[String]) -> bool {
  is_hidden(name, names)
}

fn mask_address<'a>(address: &'a str, names: &[String]) -> Cow<'a, str> {
  let start = match address.find('?') {
    Some(at) => at + 1,
    None if address.starts_with('&') => 1,
    None => return Cow::Borrowed(address),
  };
  let (path, query) = address.split_at(start);
  match mask_query(query, names) {
    Cow::Borrowed(_) => Cow::Borrowed(address),
    Cow::Owned(query) => Cow::Owned(format!("{path}{query}")),
  }
}

/// `a=1&token=x` becomes `a=1&token=***`.
#[must_use]
pub fn mask_query<'a>(query: &'a str, names: &[String]) -> Cow<'a, str> {
  let is_secret = |pair: &str| {
    let name = pair.split('=').next().unwrap_or(pair);
    // An encoded name is rare, and somebody might have a reason for it.
    pair.contains('=') && (is_hidden(name, names) || name.contains('%'))
  };
  if !query.split('&').any(is_secret) {
    return Cow::Borrowed(query);
  }
  let hide = |pair: &str| match pair.split_once('=') {
    Some((name, _)) if is_secret(pair) => format!("{name}={HIDDEN}"),
    _ => pair.to_owned(),
  };
  Cow::Owned(query.split('&').map(hide).collect::<Vec<_>>().join("&"))
}

#[cfg(test)]
mod tests {
  use super::*;

  struct Known;

  impl Facts for Known {
    fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
      Some(Cow::Borrowed(match field {
        Field::Query => "a=1&Token=x&b&%74oken=y",
        Field::AndQuery => "&token=x&a=1",
        Field::SentTarget => "/a?token=x",
        Field::Header(name) if name == "referer" => "https://a.com/x?token=1",
        Field::Path => "/a\n\"b\"",
        _ => "value",
      }))
    }
  }

  #[test]
  fn hides_secrets_and_ends_no_line() {
    let names = ["token".to_owned(), "authorization".to_owned()];
    let mask = Mask {
      facts: &Known,
      names: &names,
      escape: true,
    };
    let header = |name: &str| mask.get(&Field::Header(name.to_owned())).expect("a value");
    assert_eq!(header("authorization"), "***");
    assert_eq!(header("user-agent"), "value");
    assert_eq!(header("referer"), "https://a.com/x?token=***");
    let get = |field: Field| mask.get(&field).expect("a value").into_owned();
    assert_eq!(get(Field::Query), "a=1&Token=***&b&%74oken=***");
    assert_eq!(get(Field::AndQuery), "&token=***&a=1");
    assert_eq!(get(Field::SentTarget), "/a?token=***");
    assert_eq!(get(Field::Cookie("a".to_owned())), "***");
    assert_eq!(get(Field::QueryValue("token".to_owned())), "***");
    assert_eq!(get(Field::Path), r#"/a\n\"b\""#);
  }
}
