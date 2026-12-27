//! What every other crate may use. It uses none of them.

mod name;
mod names;
mod owner;
mod part;
mod place;
mod quiet;
mod secret;
mod tally;
mod utc;

pub use name::{Name, NameError};
pub use names::{NameHasher, Names};
pub use owner::give_to_the_owner_of_the_folder;
pub use part::Part;
pub use place::{Place, UnixSocket};
pub use quiet::QuietLog;
pub use secret::write_secret;
pub use tally::Tally;
pub use utc::Utc;

use std::io::Write;

/// Writes one line to the error output. A line that nobody can read is dropped: it must never stop
/// the gateway. Text that came from the network belongs in here with `{:?}`, which escapes it.
pub fn log(line: &str) {
  // One write for the whole line, so that lines of several threads don't mix.
  let _ = std::io::stderr().write_all(format!("{line}\n").as_bytes());
}
