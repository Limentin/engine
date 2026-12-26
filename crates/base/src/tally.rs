use crate::Name;

/// Gateways to remember for one count. A gateway can come back under another name.
const MOST: usize = 64;

/// Something that several gateways count together. Each one counts for itself and tells the others
/// how far it is, so a message may get lost or come twice.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Tally {
  own: u64,
  others: Vec<(Name, u64)>,
}

impl Tally {
  #[must_use]
  pub fn new(own: u64) -> Self {
    Self {
      own,
      others: Vec::new(),
    }
  }

  pub fn add(&mut self, count: u64) {
    self.own = self.own.saturating_add(count);
  }

  /// What this gateway counted itself.
  #[must_use]
  pub fn own(&self) -> u64 {
    self.own
  }

  #[must_use]
  pub fn sum(&self) -> u64 {
    let others = self.others.iter().map(|(_, count)| *count);
    others.fold(self.own, u64::saturating_add)
  }

  /// How far everybody is, with `me` as the name of this gateway.
  #[must_use]
  pub fn all(&self, me: &Name) -> Vec<(Name, u64)> {
    let mut all = self.others.clone();
    all.push((me.clone(), self.own));
    all
  }

  /// Hears how far somebody is. That can be this gateway before its last start.
  pub fn hear(&mut self, me: &Name, whose: &Name, count: u64) {
    if whose == me {
      self.own = self.own.max(count);
    } else if let Some((_, known)) = self.others.iter_mut().find(|(name, _)| name == whose) {
      *known = count.max(*known);
    } else if self.others.len() < MOST {
      self.others.push((whose.clone(), count));
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn name(text: &str) -> Name {
    Name::try_from(text).expect("a name")
  }

  #[test]
  fn counts_the_same_whatever_order_and_however_often_it_hears() {
    let (me, other) = (name("a"), name("b"));
    let mut tally = Tally::new(1);
    tally.add(2);
    for count in [5, 9, 5, 9] {
      tally.hear(&me, &other, count);
    }
    assert_eq!((tally.own(), tally.sum()), (3, 12));
    assert_eq!(tally.all(&me), [(other, 9), (me, 3)]);
  }

  #[test]
  fn gets_back_what_it_counted_before_a_start() {
    let me = name("a");
    let mut tally = Tally::default();
    tally.hear(&me, &me, 7);
    tally.add(1);
    assert_eq!(tally.sum(), 8);
  }
}
