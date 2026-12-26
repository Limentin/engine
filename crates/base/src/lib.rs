//! What every other crate may use. It uses none of them.

mod name;

pub use name::{Name, NameError};

use std::io::Write;

/// Writes one line to the error output. A line that nobody can read is dropped: it must never stop
/// the gateway. Text that came from the network belongs in here with `{:?}`, which escapes it.
pub fn log(line: &str) {
  // One write for the whole line, so that lines of several threads don't mix.
  let _ = std::io::stderr().write_all(format!("{line}\n").as_bytes());
}
