use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

/// Writes a file only for our own user, and never half of it.
///
/// # Errors
/// Names the file.
pub fn write_secret(file: &Path, text: &str) -> Result<(), String> {
  let write = || -> io::Result<()> {
    if let Some(folder) = file.parent() {
      fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)?;
    }
    let mut name = file.file_name().unwrap_or_default().to_owned();
    name.push(".new");
    let new = file.with_file_name(name);
    // One that was left behind could be open for others.
    let _ = fs::remove_file(&new);
    let mut out = fs::OpenOptions::new()
      .write(true)
      .create_new(true)
      .mode(0o600)
      .open(&new)?;
    out.write_all(text.as_bytes())?;
    out.sync_all()?;
    fs::rename(&new, file)
  };
  write().map_err(|error| format!("{}: {error}", file.display()))
}
