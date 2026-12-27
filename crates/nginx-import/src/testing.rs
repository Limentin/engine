//! For the tests: pieces of nginx.conf, and what becomes of them.

use std::path::Path;

use limentin_config::Config;

use crate::folder::tests::Files;
use crate::{Imported, Options};

/// Imports a whole nginx.conf. The gateway has to accept what comes out.
pub fn whole(text: &str) -> Imported {
  let files = Files::of(&[
    ("/n/nginx.conf", text),
    ("/n/more.conf", "return 200 more;"),
    ("/srv/errors/404.html", "<p>nothing"),
    ("/srv/icon.ico", ""),
  ]);
  let options = Options {
    ports: vec![(8000, 18000)],
  };
  let imported = crate::import(&files, Path::new("/n/nginx.conf"), options).expect(text);
  if let Err(error) = Config::parse(&imported.config) {
    panic!("{text}\nbecomes\n{}\n{error}", imported.config);
  }
  imported
}

pub fn http(inside: &str) -> Imported {
  whole(&format!("http {{ {inside} }}"))
}

pub fn server(inside: &str) -> Imported {
  http(&format!("server {{ {inside} }}"))
}

impl Imported {
  /// Whether these lines are below each other in the config.
  pub fn has(&self, lines: &str) -> &Self {
    // One rule on a line of its own or not, and with a comma or not, is the same.
    let all = |text: &str| {
      let lines = text.lines().map(|line| line.trim().trim_end_matches(','));
      let lines = lines.filter(|line| !line.is_empty() && !line.starts_with('#'));
      let lines = lines.map(|line| {
        let only = line
          .strip_prefix("rules = [{")
          .and_then(|line| line.strip_suffix("}]"));
        only.map_or_else(
          || line.to_owned(),
          |rule| format!("rules = [\n{{{rule}}}\n]"),
        )
      });
      lines.collect::<Vec<_>>().join("\n")
    };
    assert!(
      all(&self.config).contains(&all(lines)),
      "{lines}\nis not in\n{}",
      self.config
    );
    self
  }

  pub fn has_not(&self, text: &str) -> &Self {
    assert!(
      !self.config.contains(text),
      "{text}\nis in\n{}",
      self.config
    );
    self
  }

  /// Whether the report says this, and nothing else is missing.
  pub fn says(&self, about: &str) -> &Self {
    assert!(
      self.report.text.contains(about),
      "{about}\nis not in\n{}",
      self.report.text
    );
    self
  }

  /// Whether every line has its counterpart.
  pub fn is_all(&self) -> &Self {
    let not = self.report.missing + self.report.different;
    assert_eq!(not, 0, "{}", self.report.text);
    self
  }
}
