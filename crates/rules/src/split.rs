use limentin_base::Name;
use limentin_config::{Share, Split};

/// The part of a split for a key: always the same one, also after a restart and in another gateway
/// with the same config.
#[must_use]
pub fn choose_part<'a>(split: &'a Split, key: &str) -> Option<&'a str> {
  let mut place = place(&split.name, key);
  for (value, share) in &split.parts {
    if place < share.0 {
      return Some(value);
    }
    place -= share.0;
  }
  None
}

/// From 0 to 9999. With the name of the split, so that two splits don't pick the same people.
fn place(name: &Name, key: &str) -> u32 {
  // FNV-1a, then the mixing of MurmurHash3, because similar keys must not end up close together.
  let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
  for byte in name.as_str().bytes().chain([0]).chain(key.bytes()) {
    hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
  }
  hash = (hash ^ (hash >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
  hash = (hash ^ (hash >> 33)).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
  hash ^= hash >> 33;
  u32::try_from(hash % u64::from(Share::ALL.0)).unwrap_or(0)
}

#[cfg(test)]
mod tests {
  use limentin_config::Template;

  use super::*;

  #[test]
  fn gives_each_part_its_share_and_each_key_its_part() {
    let split = Split {
      name: Name::try_from("canary").expect("a name"),
      by: Template::parse("${client}").expect("a template"),
      parts: vec![
        ("new".to_owned(), Share(500)),
        ("old".to_owned(), Share(9500)),
      ],
    };
    let new = (0..100_000)
      .filter(|number| choose_part(&split, &format!("10.0.{number}")) == Some("new"))
      .count();
    assert!((4700..5300).contains(&new), "{new}");
    assert_eq!(choose_part(&split, "a"), choose_part(&split, "a"));
  }
}
