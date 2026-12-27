//! What every check needs.

use std::fmt;
use std::time::Duration;

use limentin_base::Name;

/// What is wrong with a config.
#[derive(Debug, Eq, PartialEq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl std::error::Error for ConfigError {}

pub type Result<T> = std::result::Result<T, ConfigError>;

pub fn wrong<T>(message: String) -> Result<T> {
  Err(ConfigError(message))
}

pub fn check_name(what: &str, text: &str) -> Result<Name> {
  Name::try_from(text).or_else(|error| wrong(format!("{what} {text:?}: {error}")))
}

pub fn above_zero(name: &str, value: u32) -> Result<u32> {
  if value == 0 {
    wrong(format!("{name} must be above 0"))
  } else {
    Ok(value)
  }
}

pub fn seconds(name: &str, value: u32) -> Result<Duration> {
  above_zero(name, value).map(|value| Duration::from_secs(u64::from(value)))
}

pub fn count(name: &str, value: u32) -> Result<usize> {
  usize::try_from(above_zero(name, value)?).or_else(|_| wrong(format!("{name} is too large")))
}
