//! Whose turn it is.

use limentin_base::Name;

/// A gateway that has an address, and since when, in milliseconds since 1970.
#[derive(Clone, Copy, Debug)]
pub struct Claim<'a> {
  pub name: &'a Name,
  pub since: u64,
}

/// Whether `me` should have an address. `here` are all gateways that can take it, this one too, in
/// the same order everywhere. `claims` are those that have it now.
///
/// Whoever has it keeps it, because every move cuts connections. Only the one that is `first` gets
/// it back. After two parts of a network didn't see each other, two may have it, and then the one
/// that has had it for longer stays.
#[must_use]
pub fn has_it(me: &Name, first: Option<&Name>, here: &[&Name], claims: &[Claim<'_>]) -> bool {
  let is_later = |name: &Name| first != Some(name);
  let present = claims.iter().filter(|claim| here.contains(&claim.name));
  let holder = present.min_by_key(|claim| (is_later(claim.name), claim.since, claim.name.as_str()));
  match holder {
    Some(holder) => holder.name == me || first == Some(me),
    None => {
      let next = here.iter().min_by_key(|name| is_later(name));
      next.is_some_and(|next| *next == me)
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn names() -> [Name; 3] {
    ["a", "b", "c"].map(|name| Name::try_from(name).expect("a name"))
  }

  /// Who should have it, in the eyes of all who are here.
  fn who(first: Option<&Name>, here: &[&Name], claims: &[(&Name, u64)]) -> Vec<String> {
    let claims: Vec<_> = claims
      .iter()
      .map(|(name, since)| Claim {
        name,
        since: *since,
      })
      .collect();
    let all = here.iter();
    let all = all.filter(|me| has_it(me, first, here, &claims));
    all.map(ToString::to_string).collect()
  }

  #[test]
  fn exactly_one_has_it_and_keeps_it() {
    let [a, b, c] = names();
    assert_eq!(who(None, &[&a, &b, &c], &[]), ["a"]);
    // a is gone.
    assert_eq!(who(None, &[&b, &c], &[]), ["b"]);
    assert_eq!(who(None, &[&b, &c], &[(&a, 1)]), ["b"]);
    // a is back, and nothing moves.
    assert_eq!(who(None, &[&a, &b, &c], &[(&b, 5)]), ["b"]);
  }

  #[test]
  fn the_first_one_gets_it_back() {
    let [a, b, c] = names();
    assert_eq!(who(Some(&b), &[&a, &b, &c], &[]), ["b"]);
    assert_eq!(who(Some(&b), &[&a, &c], &[]), ["a"]);
    // It takes it, and only then the other one lets go.
    assert_eq!(who(Some(&b), &[&a, &b, &c], &[(&a, 1)]), ["a", "b"]);
    let both = [(&a, 1), (&b, 9)];
    assert_eq!(who(Some(&b), &[&a, &b, &c], &both), ["b"]);
  }

  #[test]
  fn after_a_split_only_one_keeps_it() {
    let [a, b, c] = names();
    let both = [(&c, 3), (&b, 7)];
    assert_eq!(who(None, &[&a, &b, &c], &both), ["c"]);
    let same = [(&c, 3), (&b, 3)];
    assert_eq!(who(None, &[&a, &b, &c], &same), ["b"]);
  }
}
