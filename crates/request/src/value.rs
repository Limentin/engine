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

/// What all headers with this name say together, as RFC 9110 5.3 puts them into one. A client can
/// send the same header twice, and a rule that knows only the first one could be led past.
pub fn join<'a>(name: &str, mut values: impl Iterator<Item = &'a [u8]>) -> Option<Cow<'a, str>> {
  let mut all = String::from_utf8_lossy(values.next()?);
  for value in values {
    let between = if name.eq_ignore_ascii_case("cookie") {
      "; "
    } else {
      ", "
    };
    let text = all.to_mut();
    text.push_str(between);
    text.push_str(&String::from_utf8_lossy(value));
  }
  Some(all)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn headers_with_one_name_are_one_text() {
    let join = |name, values: &[&'static str]| join(name, values.iter().map(|one| one.as_bytes()));
    assert_eq!(join("a", &[]), None);
    assert!(matches!(join("a", &["x"]), Some(Cow::Borrowed("x"))));
    assert_eq!(join("a", &["x", "", "y"]).as_deref(), Some("x, , y"));
    assert_eq!(join("Cookie", &["a=1", "b=2"]).as_deref(), Some("a=1; b=2"));
  }

  #[test]
  fn reads_values_of_queries() {
    assert_eq!(decode("a+b%21%zz%4"), "a b!%zz%4");
    assert_eq!(decode("%C3%A9"), "é");
    assert_eq!(decode("plain"), "plain");
  }
}
