use bytes::Bytes;
use serde::de::{DeserializeOwned, Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

/// The outermost level of a JSON object. What nobody changes stays as it was written, to the last
/// digit.
#[derive(Clone)]
pub struct Object(Vec<(String, Box<RawValue>)>);

impl Object {
  /// # Errors
  /// When it isn't an object, or has a name twice. Two readers could take different ones, and a
  /// rule about one would say nothing about the other. Large letters make no other name of it.
  pub fn parse(bytes: &[u8]) -> Result<Self, String> {
    serde_json::from_slice(bytes).map_err(|error| format!("the body is no JSON object: {error}"))
  }

  #[must_use]
  pub fn raw(&self, name: &str) -> Option<&str> {
    let mut all = self.0.iter();
    all
      .find(|(known, _)| known == name)
      .map(|(_, value)| value.get())
  }

  /// `None` if it isn't there, or is something else.
  #[must_use]
  pub fn get<T: DeserializeOwned>(&self, name: &str) -> Option<T> {
    serde_json::from_str(self.raw(name)?).ok()
  }

  pub fn names(&self) -> impl Iterator<Item = &str> {
    self.0.iter().map(|(name, _)| name.as_str())
  }

  /// Puts a value in its place, or at the end if it is new.
  pub fn set(&mut self, name: &str, value: &serde_json::Value) {
    let Ok(value) = RawValue::from_string(value.to_string()) else {
      return;
    };
    match self.0.iter_mut().find(|(known, _)| known == name) {
      Some((_, old)) => *old = value,
      None => self.0.push((name.to_owned(), value)),
    }
  }

  #[must_use]
  pub fn write(&self) -> Bytes {
    let mut text = String::from("{");
    for (place, (name, value)) in self.0.iter().enumerate() {
      if place > 0 {
        text.push(',');
      }
      text.push_str(&serde_json::Value::from(name.as_str()).to_string());
      text.push(':');
      text.push_str(value.get());
    }
    text.push('}');
    text.into()
  }
}

impl<'de> Deserialize<'de> for Object {
  fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct Reader;
    impl<'de> Visitor<'de> for Reader {
      type Value = Object;

      fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an object")
      }

      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Object, A::Error> {
        let mut all: Vec<(String, Box<RawValue>)> = Vec::new();
        while let Some((name, value)) = map.next_entry::<String, Box<RawValue>>()? {
          // Requests have some twenty of them. Someone with thousands wants something else.
          if all.len() >= MOST {
            return Err(A::Error::custom("too many names"));
          }
          if all.iter().any(|(known, _)| is_like(known, &name)) {
            return Err(A::Error::custom(format!("{name:?} is there twice")));
          }
          all.push((name, value));
        }
        Ok(Object(all))
      }
    }
    deserializer.deserialize_map(Reader)
  }
}

const MOST: usize = 200;

/// Whether some reader takes one name for the other. Those in Go don't tell large letters from
/// small ones, and know that `ſ` is an old s.
#[must_use]
pub fn is_like(one: &str, other: &str) -> bool {
  let fold = |text: &str| -> String {
    let large = text.chars().flat_map(char::to_uppercase);
    large.flat_map(char::to_lowercase).collect()
  };
  one == other || fold(one) == fold(other)
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  use super::*;

  #[test]
  fn what_nobody_changes_stays_as_it_was() {
    let text = r#"{"model":"a","n": 1.10,"x":{"b" : 12345678901234567890123,"b":2}}"#;
    let mut object = Object::parse(text.as_bytes()).expect("an object");
    object.set("model", &json!("b\"c"));
    object.set("stream", &json!(true));
    let expected =
      r#"{"model":"b\"c","n":1.10,"x":{"b" : 12345678901234567890123,"b":2},"stream":true}"#;
    assert_eq!(object.write(), expected.as_bytes());
    assert_eq!(object.get::<String>("model").as_deref(), Some("b\"c"));
    assert_eq!(object.get::<String>("n"), None);
  }

  #[test]
  fn a_name_that_is_there_twice_is_refused() {
    let good = r#"{"model":"a","models":"b"}"#;
    assert!(Object::parse(good.as_bytes()).is_ok());
    // The second one spells the same name in another way.
    for bad in [
      r#"{"model":"a","model":"b"}"#,
      r#"{"model":"a","\u006dodel":"b"}"#,
      // A server in Go would take the second one.
      r#"{"model":"a","Model":"b"}"#,
      "[]",
      "{",
      "",
      r#"{"a":1} {"a":2}"#,
    ] {
      assert!(Object::parse(bad.as_bytes()).is_err(), "{bad}");
    }
    for end in 0..good.len() {
      let cut = good.get(..end).expect("a part");
      assert!(Object::parse(cut.as_bytes()).is_err(), "{cut}");
    }
    let many: Vec<String> = (0..=MOST).map(|number| format!("\"{number}\":1")).collect();
    let many = format!("{{{}}}", many.join(","));
    assert!(Object::parse(many.as_bytes()).is_err());
  }
}
