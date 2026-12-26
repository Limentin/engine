use std::borrow::Cow;

/// `a+b%21` is `a b!`. What isn't an encoding stays.
#[must_use]
pub fn decode(text: &str) -> Cow<'_, str> {
  if !text.contains(['%', '+']) {
    return Cow::Borrowed(text);
  }
  let mut bytes = Vec::with_capacity(text.len());
  let mut rest = text.as_bytes();
  while let Some((first, after)) = rest.split_first() {
    let digit = |place: usize| char::from(*after.get(place)?).to_digit(16);
    match (first, digit(0), digit(1)) {
      (b'%', Some(high), Some(low)) => {
        bytes.push(u8::try_from(high * 16 + low).unwrap_or_default());
        rest = after.get(2..).unwrap_or_default();
      }
      (b'+', ..) => {
        bytes.push(b' ');
        rest = after;
      }
      (other, ..) => {
        bytes.push(*other);
        rest = after;
      }
    }
  }
  Cow::Owned(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reads_values_of_queries() {
    assert_eq!(decode("a+b%21%zz%4"), "a b!%zz%4");
    assert_eq!(decode("%C3%A9"), "é");
    assert_eq!(decode("plain"), "plain");
  }
}
