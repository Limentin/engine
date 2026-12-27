//! Reads the config of NGINX and writes the same as a config of Limentin, with a report of every
//! line that isn't the same.

mod access;
mod command;
mod content;
mod errors;
mod folder;
mod headers;
mod import;
mod known;
mod locations;
mod logic;
mod logs;
mod notes;
mod out;
mod pools;
mod read;
mod rewrite;
mod routes;
mod scope;
mod servers;
mod streams;
#[cfg(test)]
mod testing;
mod values;
mod words;

use std::path::Path;

pub use command::translate;
pub use folder::{Disk, Folder};
pub use import::Options;
pub use notes::Report;

use crate::import::Import;
use crate::out::{Section, entry, table};

/// A config for the gateway, and what became of each line of the other one.
pub struct Imported {
  pub config: String,
  pub report: Report,
}

/// Translates a whole config, which begins with this file.
///
/// # Errors
/// When the text can't be read as a config of NGINX. What only has no counterpart is in the report.
pub fn import(folder: &dyn Folder, path: &Path, options: Options) -> Result<Imported, String> {
  let main = read::read(folder, path)?;
  let mut import = Import::new(folder, path, options);
  for block in &main {
    match block.name.as_str() {
      "http" => {
        import.http(&main, block);
        import.error_logs(&main);
        import.access_logs(block.inner());
      }
      "stream" => import.stream(&main, block),
      _ => {}
    }
  }
  if import.servers.is_empty() && import.streams.is_empty() {
    let what = "it has no server that the gateway could be. The first file is usually nginx.conf";
    return Err(format!("{}: {what}", path.display()));
  }
  let config = write(&mut import, path);
  let report = import.notes.report(&main, &import.hints);
  Ok(Imported { config, report })
}

fn write(import: &mut Import, path: &Path) -> String {
  let mut general = std::mem::take(&mut import.general);
  if !import.limits.is_empty() {
    let limits = import
      .limits
      .iter()
      .map(|(name, number)| entry(name, *number));
    general.push(entry("limits", table(limits.collect())));
  }
  let head = format!(
    "Made by `limentin import` from {}. The comments say which line each part comes from.",
    path.display()
  );
  let mut text = String::new();
  Section::new("", head, general).write(&mut text);
  let groups = [
    &import.listeners,
    &import.certificates,
    &import.tables,
    &import.limiters,
    &import.caches,
    &import.policies,
    &import.servers,
    &import.streams,
    &import.pools,
    &import.logs,
  ];
  for section in groups.into_iter().flatten() {
    section.write(&mut text);
  }
  text
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::folder::tests::Files;
  use crate::testing::whole;

  #[test]
  fn includes_are_read_and_the_comments_say_where_a_part_comes_from() {
    let imported = whole("http { server {\n include *ore.conf;\n } }");
    assert!(
      imported.config.contains("text = \"more\""),
      "{}",
      imported.config
    );
    assert!(
      imported.config.contains("# nginx.conf:1 server"),
      "{}",
      imported.config
    );
  }

  #[test]
  fn a_file_without_servers_is_refused() {
    for text in [
      "",
      "events { }",
      "http { }",
      "server { listen 80; }",
      "http { server {",
      "}",
    ] {
      let files = Files::of(&[("/c", text)]);
      assert!(
        import(&files, Path::new("/c"), Options::default()).is_err(),
        "{text}"
      );
    }
  }

  #[test]
  fn nothing_that_somebody_writes_breaks_the_import() {
    // Each beginning of a config that has a bit of everything.
    let text = "http { map $a $b { default $c; ~(x) $1; } upstream u { server a:1; } server { listen 80; \
      set $x $x$b; if ($x ~ ^(a)$) { rewrite ^/(b) /$1 break; } location ~ ^/(?!a). { proxy_pass \
      http://u/$1$x; } location / { try_files $uri @y; error_page 404 = @y; } location @y { return \
      301 $x; } } } stream { server { listen 1; proxy_pass $q; } }";
    for (end, _) in text.char_indices() {
      let (start, _) = text.split_at(end);
      let depth = start.matches('{').count() - start.matches('}').count();
      for end in ["", ";", " a;", " {}"] {
        let text = format!("{start}{end}{}", "}".repeat(depth));
        let files = Files::of(&[("/c", &text)]);
        drop(import(&files, Path::new("/c"), Options::default()));
      }
    }
  }
}
