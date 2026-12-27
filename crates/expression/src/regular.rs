use std::fmt;

use regex::{Regex, RegexBuilder};

use crate::{ExpressionError, wrong};

/// Compiled, in bytes. A longer one is an accident.
const LARGEST: usize = 1024 * 1024;

/// A regular expression. Its time grows only with the length of the text.
#[derive(Clone)]
pub struct RegularExpression(pub(crate) Regex);

impl RegularExpression {
  /// # Errors
  /// Says what is wrong with it.
  pub fn parse(text: &str) -> Result<Self, ExpressionError> {
    match RegexBuilder::new(text).size_limit(LARGEST).build() {
      Ok(regex) => Ok(Self(regex)),
      Err(error) => wrong(format!("{text:?} is no regular expression: {error}")),
    }
  }

  #[must_use]
  pub fn is_in(&self, text: &str) -> bool {
    self.0.is_match(text)
  }

  /// As it was written.
  #[must_use]
  pub fn text(&self) -> &str {
    self.0.as_str()
  }
}

impl fmt::Debug for RegularExpression {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.text().fmt(f)
  }
}

impl PartialEq for RegularExpression {
  fn eq(&self, other: &Self) -> bool {
    self.text() == other.text()
  }
}

impl Eq for RegularExpression {}
