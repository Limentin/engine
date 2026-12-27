//! The text for people: the same difference is told once, however many answers have it.

use std::fmt::Write;

use crate::Compared;
use crate::differences::Difference;
use crate::known::{Known, reason};
use crate::questions::{Question, Questions};

const MOST_EXAMPLES: usize = 3;
const MOST_GROUPS: usize = 50;

/// One difference, and the requests whose answers have it.
struct Group<'a> {
  what: &'a str,
  why: Option<String>,
  all: Vec<(&'a Question, &'a str)>,
}

/// `silent` is how many requests neither of them has answered, such as those that NGINX ends with 444.
pub fn report(
  questions: &Questions,
  found: &[Vec<Difference>],
  silent: usize,
  known: &[Known],
) -> Compared {
  let mut groups: Vec<Group> = Vec::new();
  let (mut same, mut explained, mut others) = (0, 0, 0);
  for ((question, _), differences) in questions.all.iter().zip(found) {
    let mut is_explained = true;
    for one in differences {
      let why = reason(known, question, one);
      is_explained &= why.is_some();
      let example = (question, one.detail.as_str());
      let mut there = groups.iter_mut();
      match there.find(|group| group.what == one.what && group.why == why) {
        Some(group) => group.all.push(example),
        None => groups.push(Group {
          what: &one.what,
          why,
          all: vec![example],
        }),
      }
    }
    match (differences.is_empty(), is_explained) {
      (true, _) => same += 1,
      (false, true) => explained += 1,
      (false, false) => others += 1,
    }
  }
  // Those that nobody has explained, and of them the most frequent, come last: there the eye is.
  same -= silent.min(same);
  groups.sort_by_key(|group| (group.why.is_none(), group.all.len()));
  let mut text = String::new();
  let left_out = groups.len().saturating_sub(MOST_GROUPS);
  if left_out > 0 {
    let _ = writeln!(text, "{left_out} more kinds of differences\n");
  }
  for group in groups.iter().skip(left_out) {
    write(&mut text, group);
  }
  let _ = write!(
    text,
    "{}: {same} with the same answer, {explained} different for a known reason, {others} different",
    count(questions.all.len(), "request")
  );
  if silent > 0 {
    let _ = write!(
      text,
      "\n{} that neither of them answers",
      count(silent, "request")
    );
  }
  let twice = questions.all.iter().map(|(_, count)| count - 1).sum();
  let rest = [
    (twice, "with a request that was there before"),
    (
      questions.others,
      "left out, because only GET and HEAD can be sent again without harm",
    ),
    (questions.unread, "without a request that can be read"),
  ];
  for (number, what) in rest.into_iter().filter(|(number, _)| *number > 0) {
    let _ = write!(text, "\n{} {what}", count(number, "line"));
  }
  Compared {
    text,
    is_explained: others == 0,
  }
}

fn count(number: usize, one: &str) -> String {
  format!("{number} {one}{}", if number == 1 { "" } else { "s" })
}

fn write(text: &mut String, group: &Group) {
  let _ = writeln!(text, "{}", group.what);
  if let Some(why) = &group.why {
    let _ = writeln!(text, "  because {why}");
  }
  for (question, detail) in group.all.iter().take(MOST_EXAMPLES) {
    let _ = writeln!(text, "  {}", question.show());
    if !detail.is_empty() {
      let _ = writeln!(text, "    {detail}");
    }
  }
  if group.all.len() > MOST_EXAMPLES {
    let _ = writeln!(text, "  and {} more", group.all.len() - MOST_EXAMPLES);
  }
  let _ = writeln!(text);
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_same_difference_is_told_once() {
    let requests: Vec<String> = (0..6).map(|number| format!("GET /{number}")).collect();
    let questions = crate::questions::read(&requests.join("\n\n")).expect("requests");
    let one = |what: &str| Difference {
      what: what.to_owned(),
      detail: "x".to_owned(),
    };
    let status = || vec![one("status 200, now 404")];
    let known = vec![one("header age: nothing, now \"1\"")];
    let found = [status(), status(), status(), status(), known, Vec::new()];
    let compared = report(&questions, &found, 0, &[]);
    assert!(!compared.is_explained);
    assert_eq!(
      compared.text,
      "header age: nothing, now \"1\"
  because the gateway says more about answers that it keeps
  GET /4
    x

status 200, now 404
  GET /0
    x
  GET /1
    x
  GET /2
    x
  and 1 more

6 requests: 1 with the same answer, 1 different for a known reason, 4 different"
    );
  }

  #[test]
  fn lines_that_were_not_used_are_counted() {
    let log = "\"GET /a HTTP/1.1\"\n\"GET /a HTTP/1.1\"\n\"PUT /a HTTP/1.1\"\nnothing";
    let questions = crate::questions::read(log).expect("a log");
    let compared = report(&questions, &[Vec::new()], 0, &[]);
    assert!(compared.is_explained);
    for part in [
      "1 request: 1 with",
      "
1 line with",
      "
1 line left out",
      "
1 line without",
    ] {
      assert!(compared.text.contains(part), "{part}\n{}", compared.text);
    }
  }
}
