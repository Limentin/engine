//! Names of the objects in a config: virtual servers, pools, rules.

use std::fmt;

/// The longest name, in characters. It is the limit of a DNS label, so that a name in the config
/// can also be the name of a Kubernetes object.
const LONGEST: usize = 63;

/// Lowercase letters, digits and dashes, with no dash at either end.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Name(String);

/// Why a text can't be a name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NameError {
  Empty,
  TooLong,
  DashAtTheEnds,
  Character(char),
}

impl Name {
  #[must_use]
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl TryFrom<&str> for Name {
  type Error = NameError;

  fn try_from(text: &str) -> Result<Self, Self::Error> {
    if text.is_empty() {
      return Err(NameError::Empty);
    }
    let refused = |c: &char| !matches!(c, 'a'..='z' | '0'..='9' | '-');
    if let Some(character) = text.chars().find(refused) {
      return Err(NameError::Character(character));
    }
    if text.len() > LONGEST {
      return Err(NameError::TooLong);
    }
    if text.starts_with('-') || text.ends_with('-') {
      return Err(NameError::DashAtTheEnds);
    }
    Ok(Self(text.to_owned()))
  }
}

impl fmt::Display for Name {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl fmt::Display for NameError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Empty => f.write_str("a name can't be empty"),
      Self::TooLong => write!(f, "a name has at most {LONGEST} characters"),
      Self::DashAtTheEnds => f.write_str("a name can't start or end with a dash"),
      Self::Character(c) => {
        write!(
          f,
          "a name has only lowercase letters, digits and dashes, not {c:?}"
        )
      }
    }
  }
}

impl std::error::Error for NameError {}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn accepts_letters_digits_and_dashes() {
    let name = Name::try_from("pool-1").expect("a valid name");
    assert_eq!(name.to_string(), "pool-1");
  }

  #[test]
  fn accepts_the_longest_name_and_refuses_one_more() {
    assert!(Name::try_from("a".repeat(LONGEST).as_str()).is_ok());
    assert_eq!(
      Name::try_from("a".repeat(LONGEST + 1).as_str()),
      Err(NameError::TooLong)
    );
  }

  #[test]
  fn refuses_an_empty_name() {
    assert_eq!(Name::try_from(""), Err(NameError::Empty));
  }

  #[test]
  fn refuses_a_dash_at_either_end() {
    assert_eq!(Name::try_from("-pool"), Err(NameError::DashAtTheEnds));
    assert_eq!(Name::try_from("pool-"), Err(NameError::DashAtTheEnds));
  }

  #[test]
  fn names_the_refused_character() {
    assert_eq!(Name::try_from("Pool"), Err(NameError::Character('P')));
    assert_eq!(Name::try_from("pool\n"), Err(NameError::Character('\n')));
  }
}
