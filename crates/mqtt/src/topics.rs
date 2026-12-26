//! Names of topics, and the filters that say which of them somebody means (section 4.7).

/// Whether a message can be published there.
pub fn is_topic(text: &str) -> bool {
  !text.is_empty() && !text.contains(['+', '#'])
}

/// Whether a text can stand for one level of a filter, and for nothing more. What a client says
/// about itself has to pass this before it goes into the filters of its rights.
#[must_use]
pub fn is_literal(text: &str) -> bool {
  is_topic(text) && !text.contains(['/', '\0'])
}

/// Such as `factory/+/state` or `factory/#`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Filter(String);

impl Filter {
  /// `None`: it isn't one.
  #[must_use]
  pub fn read(text: &str) -> Option<Self> {
    let mut levels = text.split('/').peekable();
    while let Some(level) = levels.next() {
      let is_good = match level {
        "#" => levels.peek().is_none(),
        "+" => true,
        level => !level.contains(['+', '#', '\0']),
      };
      if !is_good {
        return None;
      }
    }
    (!text.is_empty() && text.len() <= usize::from(u16::MAX)).then(|| Self(text.to_owned()))
  }

  /// What a client wants to hear, without the group with which it shares that (section 4.8.2).
  #[must_use]
  pub fn read_subscription(text: &str) -> Option<Self> {
    let Some(shared) = text.strip_prefix("$share/") else {
      return Self::read(text);
    };
    let (group, filter) = shared.split_once('/')?;
    is_literal(group).then(|| Self::read(filter))?
  }

  #[must_use]
  pub fn text(&self) -> &str {
    &self.0
  }

  /// Whether everything that `other` can mean is also meant by this one. A topic is a filter that
  /// means itself.
  #[must_use]
  pub fn covers(&self, other: &str) -> bool {
    // Those are about the broker itself, and nobody means them by accident.
    if other.starts_with('$') && self.0.starts_with(['+', '#']) {
      return false;
    }
    let mut theirs = other.split('/');
    for mine in self.0.split('/') {
      if mine == "#" {
        // `a/#` also means `a`, and then nothing is left of the other.
        return true;
      }
      match theirs.next() {
        None | Some("#") => return false,
        Some(level) if mine == "+" || mine == level => {}
        Some(_) => return false,
      }
    }
    theirs.next().is_none()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn covers(filter: &str, other: &str) -> bool {
    Filter::read(filter).expect("a good filter").covers(other)
  }

  #[test]
  fn a_filter_covers_the_topics_of_the_standard() {
    for (filter, topic) in [
      ("sport/tennis/#", "sport/tennis"),
      ("sport/tennis/#", "sport/tennis/a/b"),
      ("#", "a/b"),
      ("sport/+", "sport/"),
      ("+/+", "/finance"),
      ("/+", "/finance"),
      ("$SYS/#", "$SYS/a"),
      ("a", "a"),
    ] {
      assert!(covers(filter, topic), "{filter} {topic}");
    }
    for (filter, topic) in [
      ("sport/+", "sport"),
      ("sport/+", "sport/a/b"),
      ("+", "/finance"),
      ("#", "$SYS/a"),
      ("+/a", "$SYS/a"),
      ("a", "A"),
      ("a", "a/b"),
      ("a/b", "a"),
    ] {
      assert!(!covers(filter, topic), "{filter} {topic}");
    }
  }

  #[test]
  fn a_filter_covers_no_wider_one() {
    assert!(covers("a/#", "a/+/c"));
    assert!(covers("a/#", "a/#"));
    assert!(covers("a/+", "a/+"));
    for (filter, wider) in [
      ("a/+", "a/#"),
      ("a/b", "a/+"),
      ("a/b/#", "a/#"),
      ("a/b/#", "+/b/#"),
      ("a", "#"),
      ("a", "a/#"),
    ] {
      assert!(!covers(filter, wider), "{filter} {wider}");
    }
  }

  #[test]
  fn wildcards_stand_alone() {
    for good in ["#", "+", "a/+/b", "a/#", "/", "a//b"] {
      assert!(Filter::read(good).is_some(), "{good}");
    }
    for bad in ["", "a#", "a/#/b", "a+", "a/b+/c", "a\0"] {
      assert!(Filter::read(bad).is_none(), "{bad}");
    }
  }

  #[test]
  fn a_shared_subscription_counts_as_what_it_shares() {
    let shared = Filter::read_subscription("$share/g/a/#");
    assert_eq!(shared, Filter::read("a/#"));
    for bad in ["$share/g", "$share//a", "$share/+/a", "$share/g/"] {
      assert!(Filter::read_subscription(bad).is_none(), "{bad}");
    }
  }

  #[test]
  fn a_name_with_wildcards_can_not_widen_a_filter() {
    assert!(is_literal("pump-7"));
    for bad in ["", "+", "#", "a/b", "a+"] {
      assert!(!is_literal(bad), "{bad}");
    }
  }
}
