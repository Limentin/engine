//! The small language of the rules: conditions such as `method == "POST" && path ~ "^/api/"`, and
//! texts with values in them such as `/new/${1}?from=${host}`.
//!
//! Everything is checked and compiled once, when a config is read. Running it takes no lock, never
//! fails and has no loops, so a rule can't stop the gateway.

mod condition;
mod field;
mod network;
mod parse;
mod public;
mod regular;
mod template;

use std::borrow::Cow;
use std::fmt;

pub use condition::Condition;
pub use field::{Field, Moment, TimePart};
pub use network::Network;
pub use public::is_public;
pub use regular::RegularExpression;
pub use template::Template;

/// Where the values of a request come from.
pub trait Facts {
  /// `None` if there is no such thing, which counts as an empty text.
  fn get(&self, field: &Field) -> Option<Cow<'_, str>>;
}

/// What the brackets of the last regular expression that matched have found.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Found {
  pub(crate) texts: Vec<String>,
  /// They are from a value whose encoding is gone, such as one of the query. In an address they
  /// need a new one.
  pub(crate) is_decoded: bool,
}

/// Why a text of the config is not a condition or a template.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpressionError(pub(crate) String);

impl fmt::Display for ExpressionError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl std::error::Error for ExpressionError {}

fn wrong<T>(text: impl Into<String>) -> Result<T, ExpressionError> {
  Err(ExpressionError(text.into()))
}
