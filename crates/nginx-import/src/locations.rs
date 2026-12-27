//! The locations of a server, and which of them NGINX takes for a path.

use crate::logic::Logic;
use crate::notes::Notes;
use crate::read::Directive;
use crate::rewrite::NoFile;
use crate::scope::{Brackets, Scope};
use crate::words::{Names, Pattern, as_name, path};

/// One server with all its locations, whatever block they are in.
#[derive(Default)]
pub struct Site<'a> {
  pub locations: Vec<Location<'a>>,
  /// Of its routes.
  pub names: Names,
  /// Requests for files that aren't there, when the server says it for all locations.
  pub without_file: Option<NoFile<'a>>,
}

pub struct Location<'a> {
  /// The server itself for the one that nobody has written.
  pub from: &'a Directive,
  pub fits: Fits,
  /// With what is written in it.
  pub scope: Scope<'a>,
  pub parent: Option<usize>,
  /// `^~`: no regular expression counts for its paths.
  pub is_first: bool,
  /// Only for requests that come from another location.
  pub is_internal: bool,
  /// Set once something goes there by its name.
  pub name: Option<String>,
}

pub enum Fits {
  Exact(String),
  Start(String),
  Matching(Pattern),
  Named(String),
}

impl Location<'_> {
  pub fn test(&self) -> Option<Logic> {
    match &self.fits {
      Fits::Matching(pattern) => Some(pattern.test("path")),
      _ => None,
    }
  }
}

impl<'a> Site<'a> {
  /// Reads the locations of one block, and those in them.
  pub fn collect(&mut self, scope: &Scope<'a>, parent: Option<usize>, notes: &mut Notes) {
    let level = scope.chain.last().copied().unwrap_or_default();
    for one in level.iter().filter(|one| one.name == "location") {
      let (sign, text) = match one.words.as_slice() {
        [only] => split_sign(&only.text),
        _ => (one.word(0), one.word(1)),
      };
      let mut inner = scope.inside(one.inner());
      inner.brackets = None;
      let fits = match sign {
        "=" => Fits::Exact(path(text)),
        "" | "^~" if text.starts_with('@') => Fits::Named(text.to_owned()),
        "" | "^~" => Fits::Start(path(text)),
        _ => match Pattern::new(text, sign == "~*") {
          Ok(pattern) if pattern.ahead.len() > 1 || pattern.ahead.iter().any(|one| !one.is_not) => {
            notes.missing(
              one,
              "a location can only look ahead once, for what it isn't about",
            );
            continue;
          }
          Ok(pattern) => {
            let test = Some(pattern.test("path"));
            inner.brackets = Some(Brackets {
              names: pattern.names.clone(),
              test,
            });
            Fits::Matching(pattern)
          }
          Err(why) => {
            notes.missing(one, &why);
            continue;
          }
        },
      };
      let index = self.locations.len();
      self.locations.push(Location {
        from: one,
        fits,
        parent,
        is_first: sign == "^~",
        is_internal: one.inner().iter().any(|inner| inner.name == "internal"),
        name: None,
        scope: inner.clone(),
      });
      notes.done(one);
      notes.done_all(one.inner().iter().filter(|inner| inner.name == "internal"));
      self.collect(&inner, Some(index), notes);
    }
  }

  /// Whether servers can leave a file to the gateway, with `X-Accel-Redirect`.
  pub fn has_files_for_servers(&self) -> bool {
    self.locations.iter().any(|one| {
      let is_for_many = matches!(one.fits, Fits::Start(_) | Fits::Matching(_));
      let mut inner = one.from.inner().iter();
      let has_scripts = inner.any(|line| line.name.ends_with("cgi_pass"));
      one.is_internal && is_for_many && !has_scripts
    })
  }

  /// The location for a path, as NGINX looks for it.
  pub fn find(&self, path: &str) -> Option<usize> {
    self.find_in(None, path).0
  }

  /// And whether the search ends with it.
  fn find_in(&self, parent: Option<usize>, path: &str) -> (Option<usize>, bool) {
    let mut inner = self
      .locations
      .iter()
      .enumerate()
      .filter(|(_, one)| one.parent == parent);
    let is_exact = |one: &Location| matches!(&one.fits, Fits::Exact(exact) if exact == path);
    if let Some((index, _)) = inner.clone().find(|(_, one)| is_exact(one)) {
      return (Some(index), true);
    }
    let length = |one: &Location| match &one.fits {
      Fits::Start(start) if path.starts_with(start.as_str()) => Some(start.len()),
      _ => None,
    };
    let starts = inner
      .clone()
      .filter_map(|(index, one)| Some((length(one)?, index, one.is_first)));
    let longest = starts.max_by_key(|(length, ..)| *length);
    let mut found = None;
    if let Some((_, index, _)) = longest {
      let (deeper, is_final) = self.find_in(Some(index), path);
      if is_final {
        return (deeper, true);
      }
      found = Some(deeper.unwrap_or(index));
    }
    if longest.is_some_and(|(.., is_first)| is_first) {
      return (found, false);
    }
    let matching = inner.find(|(_, one)| match &one.fits {
      Fits::Matching(pattern) => pattern.is_in(path),
      _ => false,
    });
    match matching {
      Some((index, _)) => (self.find_in(Some(index), path).0.or(Some(index)), true),
      None => (found, false),
    }
  }

  /// The regular expressions that count more than this location, in their order. Empty when the
  /// gateway finds them without help, because none of them is inside of another location.
  pub fn before(&self, index: usize) -> Vec<usize> {
    let on_level = |parent: Option<usize>| {
      let all = self.locations.iter().enumerate();
      let is_it = move |(_, one): &(usize, &Location)| {
        one.parent == parent && matches!(one.fits, Fits::Matching(_))
      };
      all
        .filter(is_it)
        .map(|(index, _)| index)
        .collect::<Vec<_>>()
    };
    let mut before = on_level(Some(index));
    let mut is_deep = !before.is_empty();
    let mut at = self.locations.get(index);
    // Inside of a regular expression, no other one counts.
    while let Some(one) = at.filter(|one| matches!(one.fits, Fits::Start(_))) {
      if !one.is_first {
        let found = on_level(one.parent);
        is_deep |= one.parent.is_some() && !found.is_empty();
        before.extend(found);
      }
      at = one.parent.and_then(|parent| self.locations.get(parent));
    }
    if is_deep { before } else { Vec::new() }
  }

  /// Whether regular expressions of the server count for its paths.
  pub fn is_first(&self, index: usize) -> bool {
    let mut at = self.locations.get(index);
    while let Some(one) = at {
      match one.parent {
        None => return one.is_first,
        Some(parent) => at = self.locations.get(parent),
      }
    }
    false
  }

  /// Whether no request gets to it, because one inside of it has the same path.
  pub fn is_covered(&self, index: usize) -> bool {
    let Some(Fits::Start(path)) = self.locations.get(index).map(|one| &one.fits) else {
      return false;
    };
    let mut inner = self
      .locations
      .iter()
      .filter(|one| one.parent == Some(index));
    inner.any(|one| matches!(&one.fits, Fits::Start(other) if other == path))
  }

  pub fn has_expressions(&self) -> bool {
    self
      .locations
      .iter()
      .any(|one| matches!(one.fits, Fits::Matching(_)))
  }

  /// The name of the route for a location. From now on it has one.
  pub fn name(&mut self, index: usize) -> String {
    let Some(location) = self.locations.get_mut(index) else {
      return String::new();
    };
    if let Some(name) = &location.name {
      return name.clone();
    }
    let wish = match &location.fits {
      Fits::Named(name) => as_name(name),
      Fits::Exact(path) | Fits::Start(path) => as_name(path),
      Fits::Matching(pattern) => as_name(pattern.text.trim_start_matches("(?i)")),
    };
    let name = self.names.new_name("route", &wish);
    location.name = Some(name.clone());
    name
  }

  pub fn named(&self, name: &str) -> Option<usize> {
    let is_it = |one: &Location| matches!(&one.fits, Fits::Named(other) if other == name);
    self.locations.iter().position(is_it)
  }
}

/// `location ~\.php$` has no space, and works all the same.
fn split_sign(text: &str) -> (&str, &str) {
  for sign in ["^~", "~*", "~", "="] {
    if let Some(rest) = text.strip_prefix(sign) {
      return (sign, rest);
    }
  }
  ("", text)
}

#[cfg(test)]
mod tests {
  use std::path::Path;

  use super::*;
  use crate::folder::tests::Files;

  const LOCATIONS: &str = "
    location / {}
    location = /exact {}
    location /images/ { location ~ [.]php$ {} location /images/big/ {} }
    location ^~ /static/ { location ~ [.]gz$ {} }
    location ~ [.](png|php)$ {}
    location ~* ^/case {}
    location @named {}
  ";

  #[test]
  fn the_same_location_is_found_as_in_nginx() {
    let files = Files::of(&[("/c", LOCATIONS)]);
    let all = crate::read::read(&files, Path::new("/c")).expect("a config");
    let scope = Scope {
      chain: vec![&all],
      ..Scope::default()
    };
    let mut site = Site::default();
    site.collect(&scope, None, &mut Notes::default());
    let find = |path: &str| -> String {
      let index = site.find(path).expect("a location");
      let one = site.locations.get(index).expect("it is there");
      let inside = if one.parent.is_some() { "in " } else { "" };
      format!("{inside}{}", one.from.texts().collect::<Vec<_>>().join(" "))
    };
    for (path, location) in [
      ("/", "/"),
      ("/exact", "= /exact"),
      ("/exact/", "/"),
      ("/images/a", "/images/"),
      ("/images/a.png", "~ [.](png|php)$"),
      ("/images/a.php", "in ~ [.]php$"),
      ("/images/big/a", "in /images/big/"),
      ("/images/big/a.png", "~ [.](png|php)$"),
      ("/static/a.png", "^~ /static/"),
      ("/static/a.gz", "in ~ [.]gz$"),
      ("/a.php", "~ [.](png|php)$"),
      ("/CASE.png", "~ [.](png|php)$"),
      ("/CASE", "~* ^/case"),
    ] {
      assert_eq!(find(path), location, "{path}");
    }
    let before = |name: &str| -> Vec<&str> {
      let index = site
        .locations
        .iter()
        .position(|one| one.from.texts().last() == Some(name));
      let before = site.before(index.expect(name));
      let from = before.iter().filter_map(|index| site.locations.get(*index));
      from.map(|one| one.from.word(1)).collect()
    };
    assert!(before("/").is_empty(), "the gateway finds them by itself");
    assert_eq!(before("/images/"), ["[.]php$", "[.](png|php)$", "^/case"]);
    assert_eq!(before("/static/"), ["[.]gz$"]);
    assert!(before("/exact").is_empty() && before("^/case").is_empty());
    assert_eq!(site.named("@named"), Some(site.locations.len() - 1));
  }
}
