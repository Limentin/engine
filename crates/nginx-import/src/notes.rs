//! What became of each line, for the report.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;

use crate::known::{HANDLED, not_needed, without_counterpart};
use crate::read::Directive;

pub const UNUSED: &str = "nothing here uses it";

/// From good to bad. Of several notes about a line, the worst counts.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Kind {
  Done,
  NotNeeded,
  Different,
  Missing,
}

#[derive(Default)]
pub struct Notes(BTreeMap<usize, (Kind, String)>);

/// What became of the lines, counted, and as a text for people.
pub struct Report {
  pub text: String,
  pub lines: usize,
  pub done: usize,
  pub not_needed: usize,
  pub different: usize,
  pub missing: usize,
}

impl Notes {
  pub fn done(&mut self, one: &Directive) {
    self.note(one, Kind::Done, "");
  }

  pub fn done_all<'a>(&mut self, all: impl IntoIterator<Item = &'a Directive>) {
    all.into_iter().for_each(|one| self.done(one));
  }

  pub fn not_needed(&mut self, one: &Directive, why: &str) {
    self.note(one, Kind::NotNeeded, why);
  }

  /// It is translated, but something is not the same.
  pub fn different(&mut self, one: &Directive, how: &str) {
    self.note(one, Kind::Different, how);
  }

  pub fn missing(&mut self, one: &Directive, why: &str) {
    self.note(one, Kind::Missing, why);
  }

  pub fn is_missing(&self, one: &Directive) -> bool {
    self.of(one).0 == Kind::Missing
  }

  /// Says what it means that a check of who may come in is missing.
  pub fn closes(&mut self, one: &Directive) {
    let how = "Without this check, nobody gets in: the answer is 501";
    let (_, why) = self.of(one);
    if !why.contains(how) {
      self
        .0
        .insert(one.id, (Kind::Missing, format!("{why}. {how}")));
    }
  }

  /// Whether something is known about it.
  pub fn has(&self, one: &Directive) -> bool {
    self.0.contains_key(&one.id)
  }

  fn note(&mut self, one: &Directive, kind: Kind, text: &str) {
    let new = (kind, text.to_owned());
    match self.0.get_mut(&one.id) {
      None => drop(self.0.insert(one.id, new)),
      Some(old) if old.0 < kind => *old = new,
      Some(old) if old.0 == kind && !text.is_empty() && !old.1.contains(text) => {
        old.1 = format!("{}. Also: {text}", old.1);
      }
      Some(_) => {}
    }
  }

  fn of(&self, one: &Directive) -> (Kind, String) {
    if let Some(note) = self.0.get(&one.id) {
      return note.clone();
    }
    let name = one.name.as_str();
    if name == "include" {
      // Its lines are here one by one.
      return (Kind::Done, String::new());
    }
    if let Some(why) = not_needed(name) {
      return (Kind::NotNeeded, why.to_owned());
    }
    if HANDLED.contains(&name) {
      return (Kind::NotNeeded, UNUSED.to_owned());
    }
    let why = without_counterpart(name);
    (
      Kind::Missing,
      why.unwrap_or("the import doesn't know it").to_owned(),
    )
  }

  pub fn report(&self, all: &[Directive], extra: &[String]) -> Report {
    let mut lines = Vec::new();
    collect(self, all, &mut lines);
    let count = |kind: Kind| lines.iter().filter(|line| line.kind == kind).count();
    let mut report = Report {
      text: String::new(),
      lines: lines.len(),
      done: count(Kind::Done),
      not_needed: count(Kind::NotNeeded),
      different: count(Kind::Different),
      missing: count(Kind::Missing),
    };
    let text = &mut report.text;
    let _ = writeln!(text, "# From NGINX to Limentin\n");
    let _ = writeln!(
      text,
      "{} lines: {} translated, {} not needed, {} translated with a difference, {} not translated.",
      lines.len(),
      report.done,
      report.not_needed,
      report.different,
      report.missing
    );
    for (kind, head) in [
      (Kind::Missing, "Not translated"),
      (Kind::Different, "Translated with a difference"),
    ] {
      let some: Vec<&Line> = lines.iter().filter(|line| line.kind == kind).collect();
      if some.is_empty() {
        continue;
      }
      let _ = writeln!(text, "\n## {head}\n");
      let mut written = HashSet::new();
      for Line { one, why, .. } in some {
        // A file that several servers include is there several times.
        let line = format!("- `{}` ({}): {why}.", one.show(), one.place);
        if written.insert(line.clone()) {
          let _ = writeln!(text, "{line}");
        }
      }
    }
    if !extra.is_empty() {
      let _ = writeln!(text, "\n## Good to know\n");
      for line in extra {
        let _ = writeln!(text, "- {line}");
      }
    }
    if report.not_needed > 0 {
      let _ = writeln!(text, "\n## Not needed\n");
      for (why, names) in reasons(&lines) {
        let names: Vec<String> = names
          .iter()
          .map(|(name, places)| format!("`{name}` ({})", places.join(", ")))
          .collect();
        let _ = writeln!(text, "- {}: {why}.", names.join(", "));
      }
    }
    report
  }
}

/// One line of the config, with the worst that was said about it.
struct Line<'a> {
  one: &'a Directive,
  kind: Kind,
  why: String,
  /// It is only not needed because the block around it isn't.
  is_covered: bool,
}

fn collect<'a>(notes: &Notes, all: &'a [Directive], lines: &mut Vec<Line<'a>>) {
  for one in all {
    let (kind, why) = notes.of(one);
    let mut inner = Vec::new();
    if kind != Kind::Missing {
      collect(notes, one.inner(), &mut inner);
    }
    if kind == Kind::NotNeeded {
      // What is in a block that nothing needs isn't needed either.
      for line in inner.iter_mut().filter(|line| !notes.has(line.one)) {
        (line.kind, line.is_covered) = (Kind::NotNeeded, true);
        line.why.clone_from(&why);
      }
    }
    lines.push(Line {
      one,
      kind,
      why,
      is_covered: false,
    });
    lines.append(&mut inner);
  }
}

type Places = BTreeMap<String, Vec<String>>;

/// What isn't needed, by the reason: names and where they are. A file that several servers include
/// is there several times. If one of them needs a line, it isn't here.
fn reasons<'a>(lines: &'a [Line]) -> BTreeMap<&'a str, Places> {
  let id = |line: &Line| (line.one.place.to_string(), line.one.show());
  let mut known: HashMap<(String, String), &str> = HashMap::new();
  for line in lines.iter().filter(|line| line.kind != Kind::NotNeeded) {
    known.insert(id(line), "");
  }
  for line in lines.iter().filter(|line| line.kind == Kind::NotNeeded) {
    let why = known.entry(id(line)).or_insert(&line.why);
    if *why == UNUSED {
      *why = &line.why;
    }
  }
  let mut reasons: BTreeMap<&str, Places> = BTreeMap::new();
  for line in lines.iter().filter(|line| !line.is_covered) {
    let Some(why) = known.remove(&id(line)).filter(|why| !why.is_empty()) else {
      continue;
    };
    let names = reasons.entry(why).or_default();
    let places = names.entry(line.one.name.clone()).or_default();
    places.push(line.one.place.to_string());
  }
  reasons
}

#[cfg(test)]
mod tests {
  use crate::testing::{http, server};

  #[test]
  fn every_line_is_counted_and_the_bad_ones_have_a_reason() {
    let report =
      server("sendfile on; location / { perl x; return 204; } sub_filter a b; strange 1;").report;
    assert_eq!(
      (
        report.done,
        report.not_needed,
        report.different,
        report.missing
      ),
      (4, 1, 0, 3)
    );
    assert_eq!(report.lines, 8);
    for part in [
      "8 lines: 4 translated, 1 not needed, 0 translated with a difference, 3 not translated.",
      "- `sub_filter a b` (nginx.conf:1): the plugin replace-text",
      "- `strange 1` (nginx.conf:1): the import doesn't know it.",
      "- `sendfile` (nginx.conf:1): the gateway does this by itself.",
    ] {
      assert!(report.text.contains(part), "{part}\n{}", report.text);
    }
  }

  #[test]
  fn lines_with_the_same_reason_stand_together() {
    let text = "sendfile on; tcp_nopush on; types { a/b c; }
      server { tcp_nopush off; return 204; }";
    let text = http(text).report.text;
    for part in [
      "- `sendfile` (nginx.conf:1), `tcp_nopush` (nginx.conf:1, nginx.conf:2): the gateway does",
      "- `types` (nginx.conf:1): nothing here uses it.",
    ] {
      assert!(text.contains(part), "{part}\n{text}");
    }
    assert!(!text.contains("`a/b`"), "{text}");
  }

  #[test]
  fn what_is_in_a_block_that_nothing_uses_is_not_needed() {
    let report = http("map $a $b { default 1; ~x 2; } server { return 204; }").report;
    assert_eq!(
      (report.not_needed, report.missing),
      (3, 0),
      "{}",
      report.text
    );
  }
}
