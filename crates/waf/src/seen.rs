//! What a filter found so far, for people who decide what isn't an attack.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use serde::Serialize;

use crate::finding::Finding;
use crate::pattern::general;

/// Different things to remember. An attacker can make up as many as they like.
const MOST: usize = 1000;
/// Clients to tell apart for each.
const MOST_CLIENTS: usize = 100;
/// What is found on so many paths belongs to the whole application, not to a page.
const MANY_PATHS: usize = 5;

#[derive(Default)]
pub struct Seen {
  all: Mutex<HashMap<Key, One>>,
}

#[derive(Eq, Hash, PartialEq)]
struct Key {
  rule: String,
  path: String,
  place: String,
}

struct One {
  finding: Finding,
  count: u64,
  clients: HashSet<IpAddr>,
}

/// Something that was found, and what to write into the config if it isn't an attack.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Suggestion {
  #[serde(flatten)]
  pub finding: Finding,
  /// With a `*` for each number or key in it, or `/` if it was found on many.
  pub path: String,
  pub count: u64,
  /// How many different ones, up to 100. An attack mostly comes from few.
  pub clients: usize,
  pub exception: String,
}

impl Seen {
  pub fn add(&self, findings: &[Finding], path: &str, client: IpAddr) {
    let path = general(path);
    let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
    for finding in findings {
      let key = Key {
        rule: finding.rule.clone(),
        path: path.clone(),
        place: finding.place.clone(),
      };
      let is_full = all.len() >= MOST;
      if is_full && !all.contains_key(&key) {
        continue;
      }
      let one = all.entry(key).or_insert_with(|| One {
        finding: finding.clone(),
        count: 0,
        clients: HashSet::new(),
      });
      one.count += 1;
      if one.clients.len() < MOST_CLIENTS {
        one.clients.insert(client);
      }
    }
  }

  /// The most frequent first.
  pub fn suggestions(&self) -> Vec<Suggestion> {
    let all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
    let mut paths: HashMap<_, Vec<_>> = HashMap::new();
    for (key, one) in all.iter() {
      let same = paths.entry((&key.rule, &key.place)).or_default();
      same.push((key.path.as_str(), one));
    }
    let mut suggestions = Vec::new();
    for same in paths.values() {
      let is_everywhere = same.len() >= MANY_PATHS;
      let groups = same.chunks(if is_everywhere { same.len() } else { 1 });
      for group in groups {
        let Some((path, first)) = group.first() else {
          continue;
        };
        let clients: HashSet<_> = group.iter().flat_map(|(_, one)| &one.clients).collect();
        let path = if is_everywhere { "/" } else { path };
        suggestions.push(Suggestion {
          exception: exception(&first.finding, path),
          finding: first.finding.clone(),
          path: path.to_owned(),
          count: group.iter().map(|(_, one)| one.count).sum(),
          clients: clients.len().min(MOST_CLIENTS),
        });
      }
    }
    drop(paths);
    drop(all);
    suggestions.sort_by(|a, b| {
      let order = b.count.cmp(&a.count).then_with(|| a.path.cmp(&b.path));
      order.then_with(|| a.finding.rule.cmp(&b.finding.rule))
    });
    suggestions
  }
}

/// As narrow as it can be written.
fn exception(finding: &Finding, path: &str) -> String {
  let rule = match finding.rule.parse::<u32>() {
    Ok(number) => number.to_string(),
    Err(_) => format!("{:?}", finding.rule),
  };
  let field = finding.field.as_ref().filter(|field| field.is_writable());
  let field = field.map_or_else(String::new, |field| format!(", field = {:?}", field.text()));
  format!("{{ rule = {rule}, path = {path:?}{field} }}")
}

#[cfg(test)]
mod tests {
  use limentin_config::FilterField;

  use super::*;

  #[test]
  fn suggests_the_narrowest_exception() {
    let seen = Seen::default();
    let field = Some(FilterField::Value("text".to_owned()));
    let often = Finding::own("942100", "SQL".to_owned(), field);
    let odd = Some(FilterField::Value("a'b".to_owned()));
    let once = Finding::own("api-body", "No".to_owned(), odd);
    for number in 1..=3_u8 {
      let client = IpAddr::from([192, 0, 2, number]);
      seen.add(
        std::slice::from_ref(&often),
        &format!("/notes/{number}"),
        client,
      );
    }
    seen.add(&[once], "/", IpAddr::from([192, 0, 2, 1]));
    let all = seen.suggestions();
    let texts: Vec<_> = all.iter().map(|one| one.exception.as_str()).collect();
    assert_eq!(
      texts,
      [
        "{ rule = 942100, path = \"/notes/*\", field = \"value.text\" }",
        "{ rule = \"api-body\", path = \"/\" }",
      ]
    );
    let first = all.first().expect("a suggestion");
    assert_eq!((first.count, first.clients), (3, 3));
  }

  #[test]
  fn what_every_page_has_is_one_suggestion() {
    let seen = Seen::default();
    let field = Some(FilterField::Header("host".to_owned()));
    let finding = Finding::own("920350", "A number".to_owned(), field);
    for (number, page) in ["a", "b", "c", "d", "e"].iter().enumerate() {
      assert_eq!(seen.suggestions().len(), number);
      let client = IpAddr::from([192, 0, 2, 1]);
      seen.add(std::slice::from_ref(&finding), &format!("/{page}"), client);
    }
    let all = seen.suggestions();
    let first = all.first().expect("a suggestion");
    assert_eq!((all.len(), first.count, first.clients), (1, 5, 1));
    let wanted = "{ rule = 920350, path = \"/\", field = \"header.host\" }";
    assert_eq!(first.exception, wanted);
  }

  #[test]
  fn an_attacker_cannot_fill_the_memory() {
    let seen = Seen::default();
    for number in 0..MOST * 2 {
      let finding = Finding::own(&format!("rule-{number}"), String::new(), None);
      seen.add(&[finding], "/", IpAddr::from([192, 0, 2, 1]));
    }
    assert_eq!(seen.suggestions().len(), MOST);
  }
}
