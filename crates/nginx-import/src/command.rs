//! `limentin import`: from the files of NGINX to one of ours.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use crate::{Disk, Options, import};

/// Writes the config and next to it the report, and says in short what became of the lines.
///
/// # Errors
/// When an option or a file is wrong, or when one of the new files is there already.
pub fn write_import(from: &str, to: &str, words: &[&str]) -> Result<String, String> {
  let options = options(words)?;
  let (to, report) = (Path::new(to), Path::new(to).with_extension("md"));
  let done = import(&Disk, Path::new(from), options)?;
  write_new(to, &done.config)?;
  write_new(&report, &done.report.text)?;
  let counts = &done.report;
  Ok(format!(
    "{}: {} lines, {} translated, {} not needed, {} with a difference, {} not translated\n{}: \
     what became of them",
    to.display(),
    counts.lines,
    counts.done,
    counts.not_needed,
    counts.different,
    counts.missing,
    report.display()
  ))
}

fn options(words: &[&str]) -> Result<Options, String> {
  let mut options = Options::default();
  let mut words = words.iter();
  while let Some(word) = words.next() {
    if *word != "--port" {
      return Err(format!("import has no option {word}"));
    }
    let ports = words.next().and_then(|ports| ports.split_once('='));
    let ports = ports.and_then(|(from, to)| Some((from.parse().ok()?, to.parse().ok()?)));
    let ports = ports.ok_or("--port needs two numbers, for example 80=18080")?;
    options.ports.push(ports);
  }
  Ok(options)
}

/// Never over a file that somebody may have changed by hand.
fn write_new(path: &Path, text: &str) -> Result<(), String> {
  let file = OpenOptions::new().write(true).create_new(true).open(path);
  file
    .and_then(|mut file| file.write_all(text.as_bytes()))
    .map_err(|error| format!("{}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn files_that_are_there_stay_as_they_are() {
    let folder = std::env::temp_dir().join(format!("limentin-import-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    let path = |name: &str| folder.join(name).display().to_string();
    std::fs::write(
      path("nginx.conf"),
      "http { server { listen 80; return 204; } }",
    )
    .expect("a file");
    let import = |words: &[&str]| write_import(&path("nginx.conf"), &path("new.toml"), words);
    assert!(import(&["--port", "80"]).is_err() && import(&["--else"]).is_err());
    let said = import(&["--port", "80=18080"]).expect("it is new");
    assert!(said.contains("4 lines, 4 translated"), "{said}");
    let config = std::fs::read_to_string(path("new.toml")).expect("it is there");
    assert!(config.contains("0.0.0.0:18080"), "{config}");
    assert!(std::fs::exists(path("new.md")).expect("a folder"));
    assert!(import(&[]).is_err(), "it is there now");
    std::fs::remove_dir_all(&folder).expect("it is ours");
  }
}
