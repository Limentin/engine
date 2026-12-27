//! `limentin import`: what the command says, and the report next to the config.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use crate::{Disk, Imported, Options, import};

/// Translates the config in this file. `words` can be `--port <old>=<new>`, also several times.
///
/// # Errors
/// When an option or a file is wrong.
pub fn translate(from: &str, words: &[&str]) -> Result<Imported, String> {
  import(&Disk, Path::new(from), options(words)?)
}

impl Imported {
  /// Writes the report next to the config, and says in short what became of the lines.
  ///
  /// # Errors
  /// When the file can't be written, or when it is there already.
  pub fn write_report(&self, config: &str) -> Result<String, String> {
    let file = Path::new(config).with_extension("md");
    write_new(&file, &self.report.text)?;
    let counts = &self.report;
    Ok(format!(
      "{config}: {} lines, {} translated, {} not needed, {} with a difference, {} not \
       translated\n{}: what became of them",
      counts.lines,
      counts.done,
      counts.not_needed,
      counts.different,
      counts.missing,
      file.display()
    ))
  }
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
    let import = |words: &[&str]| translate(&path("nginx.conf"), words);
    assert!(import(&["--port", "80"]).is_err() && import(&["--else"]).is_err());
    let done = import(&["--port", "80=18080"]).expect("a good config");
    assert!(done.config.contains("0.0.0.0:18080"), "{}", done.config);
    let said = done.write_report(&path("new.toml")).expect("it is new");
    assert!(said.contains("4 lines, 4 translated"), "{said}");
    assert!(std::fs::exists(path("new.md")).expect("a folder"));
    done
      .write_report(&path("new.toml"))
      .expect_err("it is there now");
    std::fs::remove_dir_all(&folder).expect("it is ours");
  }
}
