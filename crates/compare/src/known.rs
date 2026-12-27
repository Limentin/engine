//! Differences that somebody wants, each with its reason.

use http::header::IF_MODIFIED_SINCE;
use limentin_config::RegularExpression;
use serde::Deserialize;

use crate::differences::Difference;
use crate::questions::Question;

pub struct Known {
  requests: Option<RegularExpression>,
  difference: String,
  why: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
  known: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
  /// Which requests it is about, such as `^GET /api/`. Without it, all.
  requests: Option<String>,
  /// How the line of the report begins, such as `header x-cache`.
  difference: String,
  why: String,
}

pub fn read(text: &str) -> Result<Vec<Known>, String> {
  let file: File = toml::from_str(text).map_err(|error| error.message().to_owned())?;
  let known = file.known.into_iter().map(|one| {
    let parse = |text: String| RegularExpression::parse(&text).map_err(|error| error.to_string());
    if one.why.trim().is_empty() || one.difference.trim().is_empty() {
      return Err("each one needs a difference and a why".to_owned());
    }
    Ok(Known {
      requests: one.requests.map(parse).transpose()?,
      difference: one.difference,
      why: one.why,
    })
  });
  known.collect()
}

fn is_script(what: &str) -> bool {
  let old = ["application/javascript", "application/x-javascript"];
  let types = what
    .strip_prefix("header content-type: ")
    .and_then(|rest| rest.split_once(", now "));
  types.is_some_and(|(before, now)| {
    let before = before.trim_matches('"');
    let end = old.iter().find_map(|old| before.strip_prefix(old));
    end.is_some_and(|end| now.trim_matches('"') == format!("text/javascript{end}"))
  })
}

/// Why a difference is no mistake, if somebody knows it.
pub fn reason(known: &[Known], question: &Question, difference: &Difference) -> Option<String> {
  let what = difference.what.as_str();
  let is_it = |one: &&Known| {
    let fits = one
      .requests
      .as_ref()
      .is_none_or(|all| all.is_in(&question.show()));
    fits && what.starts_with(&one.difference)
  };
  if let Some(one) = known.iter().find(is_it) {
    return Some(one.why.clone());
  }
  let is_new = |name: &str| what.starts_with(&format!("header {name}: nothing, now"));
  let target = question.target.as_str().to_ascii_lowercase();
  let is_odd = ["/../", "/./", "%2f", "%5c", "%2e", "%00"]
    .iter()
    .any(|part| target.contains(part));
  let why = if is_new("alt-svc") {
    "the gateway says that it has HTTP/3"
  } else if is_new("accept-ranges") || is_new("age") {
    "the gateway says more about answers that it keeps"
  } else if is_new("retry-after") {
    "the gateway says when to try again"
  } else if is_new("allow") {
    "the gateway says which methods there are"
  } else if what == "header vary: now also accept-encoding" {
    "caches have to know that the answer is packed for some clients"
  } else if what.starts_with("header x-accel-") && what.contains(": nothing, now ") {
    "NGINX takes out what servers say to it"
  } else if is_script(what) {
    "scripts have had this type since RFC 9239"
  } else if what == "status 200, now 304" && question.has(&IF_MODIFIED_SINCE) {
    "NGINX only knows the exact time of a file, and the gateway also later ones"
  } else if what.starts_with("status ") && what.ends_with(", now 400") && is_odd {
    "the gateway refuses a path that servers read in different ways"
  } else {
    return None;
  };
  Some(why.to_owned())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn difference(what: &str) -> Difference {
    Difference {
      what: what.to_owned(),
      detail: String::new(),
    }
  }

  fn question(target: &str) -> Question {
    let mut all = crate::questions::read(&format!("GET {target}"))
      .expect("a request")
      .all;
    all.remove(0).0
  }

  #[test]
  fn a_reason_is_for_some_requests_and_one_difference() {
    let known = "[[known]]\nrequests = '^GET /a'\ndifference = 'header x-b'\nwhy = 'because'";
    let known = read(known).expect("a good one");
    let why = |target: &str, what: &str| reason(&known, &question(target), &difference(what));
    assert_eq!(
      why("/a/x", "header x-b: 1, now 2").as_deref(),
      Some("because")
    );
    assert_eq!(why("/b", "header x-b: 1, now 2"), None);
    assert_eq!(why("/a", "header x-c: 1, now 2"), None);
    assert!(why("/b", "header alt-svc: nothing, now h3").is_some());
    assert_eq!(why("/b", "header alt-svc: h3, now nothing"), None);
    let types =
      |now: &str| format!("header content-type: \"application/javascript\", now \"{now}\"");
    assert!(why("/b", &types("text/javascript")).is_some());
    assert_eq!(why("/b", &types("text/plain")), None);
    assert!(why("/b/../c", "status 200, now 400").is_some());
    assert_eq!(why("/b", "status 200, now 400"), None);
  }

  #[test]
  fn a_reason_has_to_be_written() {
    for wrong in [
      "[[known]]\ndifference = 'a'\nwhy = ' '",
      "[[known]]\ndifference = ''\nwhy = 'a'",
      "[[known]]\ndifference = 'a'",
      "[[known]]\ndifference = 'a'\nwhy = 'a'\nrequests = '('",
      "[[known]]\ndifference = 'a'\nwhy = 'a'\nelse = 1",
      "",
    ] {
      assert!(read(wrong).is_err(), "{wrong}");
    }
  }
}
