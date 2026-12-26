//! Which of several servers gets the next request. Decisions only.

/// A server as the balancing sees it.
#[derive(Clone, Copy, Debug)]
pub struct Candidate {
  /// Its weight, times how far it has warmed up.
  pub weight: u64,
  /// Requests it is working on.
  pub active: usize,
  /// How long it took to answer lately, in microseconds.
  pub latency: u64,
  /// Names the server in a hash, the same on every gateway.
  pub seed: u64,
}

/// Smooth weighted round robin, as in NGINX: weights 2 and 1 give a b a, not a a b.
/// `credits` belong to the servers and stay between calls.
pub fn round_robin(candidates: &[Candidate], credits: &mut [i64]) -> Option<usize> {
  let mut total = 0;
  let mut best: Option<(usize, i64)> = None;
  for (index, (candidate, credit)) in candidates.iter().zip(credits.iter_mut()).enumerate() {
    let weight = i64::try_from(candidate.weight).unwrap_or(i64::MAX);
    total += weight;
    *credit = credit.saturating_add(weight);
    if best.is_none_or(|(_, most)| *credit > most) {
      best = Some((index, *credit));
    }
  }
  let (index, _) = best?;
  if let Some(credit) = credits.get_mut(index) {
    *credit = credit.saturating_sub(total);
  }
  Some(index)
}

/// The one with the least of `load` for its weight. Between equals, `turn` decides.
pub fn least(
  candidates: &[Candidate],
  turn: usize,
  load: impl Fn(&Candidate) -> u128,
) -> Option<usize> {
  let count = candidates.len();
  let start = turn.checked_rem(count)?;
  (start..count)
    .chain(0..start)
    .filter_map(|index| candidates.get(index).map(|candidate| (index, candidate)))
    .min_by(|(_, a), (_, b)| {
      // a.load / a.weight < b.load / b.weight, without dividing.
      let left = load(a).saturating_mul(u128::from(b.weight));
      let right = load(b).saturating_mul(u128::from(a.weight));
      left.cmp(&right)
    })
    .map(|(index, _)| index)
}

/// Requests after this one is added.
pub fn connections(candidate: &Candidate) -> u128 {
  candidate.active as u128 + 1
}

/// The time until an answer, if its requests are worked off one after the other.
pub fn time(candidate: &Candidate) -> u128 {
  u128::from(candidate.latency.max(1)) * connections(candidate)
}

/// Two at random by weight, then the less busy one. `random(n)` gives a number below `n`.
pub fn random_two(candidates: &[Candidate], mut random: impl FnMut(u64) -> u64) -> Option<usize> {
  let first = by_weight(candidates, None, &mut random)?;
  let Some(second) = by_weight(candidates, Some(first), &mut random) else {
    return Some(first);
  };
  let (a, b) = (candidates.get(first)?, candidates.get(second)?);
  let second_is_less =
    connections(b) * u128::from(a.weight) < connections(a) * u128::from(b.weight);
  Some(if second_is_less { second } else { first })
}

fn by_weight(
  candidates: &[Candidate],
  except: Option<usize>,
  random: &mut impl FnMut(u64) -> u64,
) -> Option<usize> {
  let others = || {
    candidates
      .iter()
      .enumerate()
      .filter(move |(index, _)| Some(*index) != except)
  };
  let total: u64 = others().map(|(_, candidate)| candidate.weight).sum();
  if total == 0 {
    return None;
  }
  let mut left = random(total);
  for (index, candidate) in others() {
    if left < candidate.weight {
      return Some(index);
    }
    left -= candidate.weight;
  }
  None
}

/// Every server scores for a key and the best score wins (rendezvous hashing). When a server goes,
/// only its own keys move.
pub fn hash(candidates: &[Candidate], key: &[u8]) -> Option<usize> {
  let key = fingerprint(key);
  let score = |candidate: &Candidate| {
    let mixed = mix(key ^ candidate.seed);
    // A number between 0 and 1, both excluded, so the logarithm is finite and below 0.
    let part = ((mixed >> 12) as f64 + 0.5) / (1_u64 << 52) as f64;
    -(candidate.weight as f64) / part.ln()
  };
  candidates
    .iter()
    .enumerate()
    .max_by(|(_, a), (_, b)| score(a).total_cmp(&score(b)))
    .map(|(index, _)| index)
}

/// FNV-1a, then mixed. Written out here because the result must be the same on every gateway and
/// after every update of Rust. It isn't meant to resist an attacker.
pub fn fingerprint(bytes: &[u8]) -> u64 {
  let hash = bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
    (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
  });
  mix(hash)
}

/// The last step of SplitMix64: each bit of the input changes about half of the output.
fn mix(value: u64) -> u64 {
  let value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
  let value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
  value ^ (value >> 31)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn candidate(weight: u64, active: usize, latency: u64, name: &str) -> Candidate {
    Candidate {
      weight,
      active,
      latency,
      seed: fingerprint(name.as_bytes()),
    }
  }

  fn weights(weights: &[u64]) -> Vec<Candidate> {
    let names = ["a", "b", "c", "d"];
    weights
      .iter()
      .zip(names)
      .map(|(weight, name)| candidate(*weight, 0, 0, name))
      .collect()
  }

  /// How often each one is picked in `rounds` rounds.
  fn counts(size: usize, rounds: u32, mut pick: impl FnMut(u32) -> Option<usize>) -> Vec<u32> {
    let mut counts = vec![0; size];
    for round in 0..rounds {
      let index = pick(round).expect("one");
      *counts.get_mut(index).expect("in range") += 1;
    }
    counts
  }

  #[test]
  fn nobody_is_picked_from_nothing() {
    assert_eq!(round_robin(&[], &mut []), None);
    assert_eq!(least(&[], 3, connections), None);
    assert_eq!(random_two(&[], |_| 0), None);
    assert_eq!(hash(&[], b"key"), None);
  }

  #[test]
  fn round_robin_follows_the_weights_and_mixes_them() {
    let candidates = weights(&[5, 1, 1]);
    let mut credits = [0; 3];
    let picked: Vec<_> = (0..7)
      .filter_map(|_| round_robin(&candidates, &mut credits))
      .collect();
    assert_eq!(picked, [0, 0, 1, 0, 2, 0, 0]);
    assert_eq!(credits, [0; 3]);
  }

  #[test]
  fn least_connections_counts_the_weight() {
    let busy = [candidate(1, 1, 0, "a"), candidate(3, 3, 0, "b")];
    assert_eq!(least(&busy, 0, connections), Some(1));
    let equal = weights(&[1, 1, 1]);
    assert_eq!(
      counts(3, 9, |turn| least(&equal, turn as usize, connections)),
      [3; 3]
    );
  }

  #[test]
  fn least_time_prefers_the_fast_one_until_it_is_busy() {
    let fast = candidate(1, 1, 100, "a");
    let slow = candidate(1, 0, 1000, "b");
    assert_eq!(least(&[fast, slow], 0, time), Some(0));
    let busy = Candidate { active: 20, ..fast };
    assert_eq!(least(&[busy, slow], 0, time), Some(1));
  }

  #[test]
  fn random_two_takes_the_less_busy_one() {
    let two = [candidate(1, 9, 0, "a"), candidate(1, 0, 0, "b")];
    for number in 0..2 {
      assert_eq!(random_two(&two, |most| number % most), Some(1));
    }
    assert_eq!(random_two(&weights(&[4]), |_| 0), Some(0));
  }

  #[test]
  fn a_hash_spreads_by_weight() {
    let candidates = weights(&[1, 1, 2]);
    let counts = counts(3, 40_000, |key| hash(&candidates, &key.to_be_bytes()));
    for (count, expected) in counts.iter().zip([10_000, 10_000, 20_000]) {
      assert!(count.abs_diff(expected) < 600, "{counts:?}");
    }
  }

  #[test]
  fn when_a_server_goes_only_its_keys_move() {
    let all = weights(&[1, 1, 1, 1]);
    let without_last = weights(&[1, 1, 1]);
    for key in 0..5000_u32 {
      let before = hash(&all, &key.to_be_bytes()).expect("one");
      let after = hash(&without_last, &key.to_be_bytes()).expect("one");
      assert!(before == 3 || before == after, "key {key} moved");
    }
  }

  #[test]
  fn a_hash_is_the_same_everywhere_and_forever() {
    // Worked out by a separate program.
    assert_eq!(fingerprint(b"limentin"), 8_374_126_805_917_989_544);
  }
}
