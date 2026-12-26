/// A path and all below it. A `*` stands for one part.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathPattern(Vec<String>);

impl PathPattern {
  pub fn new(text: &str) -> Self {
    Self(parts(text).map(str::to_owned).collect())
  }

  /// `path` has to be cleaned up, or `/open/../secret` would be below `/open`.
  pub fn covers(&self, path: &str) -> bool {
    let mut there = parts(path);
    let mut wanted = self.0.iter();
    wanted.all(|wanted| {
      there
        .next()
        .is_some_and(|part| wanted == "*" || wanted == part)
    })
  }
}

fn parts(path: &str) -> impl Iterator<Item = &str> {
  path.split('/').filter(|part| !part.is_empty())
}

/// A path that others with another number, key or name of a file in it have too.
pub fn general(path: &str) -> String {
  let is_one_of_many = |part: &str| {
    let digits = part.bytes().filter(u8::is_ascii_digit).count();
    digits == part.len() || (part.len() >= 16 && digits >= 2)
  };
  let mut general = String::new();
  for part in parts(path) {
    general.push('/');
    general.push_str(if is_one_of_many(part) { "*" } else { part });
  }
  if general.is_empty() {
    "/".to_owned()
  } else {
    general
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_pattern_covers_what_is_below_it() {
    for (pattern, path, wanted) in [
      ("/", "/anything", true),
      ("/a", "/a", true),
      ("/a/", "/a/b/c", true),
      ("/a", "/ab", false),
      ("/a/b", "/a", false),
      ("/a/*/c", "/a/7/c/d", true),
      ("/a/*/c", "/a/7/8/c", false),
      ("/a/*", "/a", false),
    ] {
      let pattern = PathPattern::new(pattern);
      assert_eq!(pattern.covers(path), wanted, "{pattern:?} {path}");
    }
  }

  #[test]
  fn numbers_and_keys_become_a_star() {
    assert_eq!(general("/orders/1234/note"), "/orders/*/note");
    let key = "/files/0b2f9f0e-93d0-4d1c-9a56-0c7a2d3e4f50";
    assert_eq!(general(key), "/files/*");
    assert_eq!(general("/v2/articles"), "/v2/articles");
    assert_eq!(general("/"), "/");
  }
}
