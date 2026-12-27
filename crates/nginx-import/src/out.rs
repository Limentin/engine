//! Our config as text, in the order in which people read it.

use std::fmt::Write;

/// Longer lists get a line for each item.
const WIDTH: usize = 100;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
  Text(String),
  Number(u64),
  Decimal(f64),
  Yes(bool),
  List(Vec<Value>),
  Table(Entries),
}

/// The keys of a table with their values, in this order.
pub type Entries = Vec<(String, Value)>;

impl From<&str> for Value {
  fn from(text: &str) -> Self {
    Self::Text(text.to_owned())
  }
}

impl From<String> for Value {
  fn from(text: String) -> Self {
    Self::Text(text)
  }
}

impl From<u64> for Value {
  fn from(number: u64) -> Self {
    Self::Number(number)
  }
}

impl From<u32> for Value {
  fn from(number: u32) -> Self {
    Self::Number(number.into())
  }
}

impl From<u16> for Value {
  fn from(number: u16) -> Self {
    Self::Number(number.into())
  }
}

impl From<bool> for Value {
  fn from(yes: bool) -> Self {
    Self::Yes(yes)
  }
}

impl<T: Into<Value>> From<Vec<T>> for Value {
  fn from(list: Vec<T>) -> Self {
    Self::List(list.into_iter().map(Into::into).collect())
  }
}

/// A key with its value.
pub fn entry(key: &str, value: impl Into<Value>) -> (String, Value) {
  (key.to_owned(), value.into())
}

pub fn table(entries: Entries) -> Value {
  Value::Table(entries)
}

/// One text, or a list if there are several.
pub fn one_or_many(mut texts: Vec<String>) -> Value {
  match (texts.pop(), texts.is_empty()) {
    (Some(only), true) => only.into(),
    (Some(last), false) => {
      texts.push(last);
      texts.into()
    }
    (None, _) => Value::List(Vec::new()),
  }
}

/// A part of the file with a head such as `[[pools]]`.
#[derive(Clone, Debug, Default)]
pub struct Section {
  /// Without it, the entries stand at the beginning of the file.
  pub head: String,
  pub comments: Vec<String>,
  pub entries: Entries,
  pub children: Vec<Section>,
}

impl Section {
  pub fn new(head: &str, comment: String, entries: Entries) -> Self {
    Self {
      head: head.to_owned(),
      comments: vec![comment],
      entries,
      children: Vec::new(),
    }
  }

  pub fn write(&self, text: &mut String) {
    if !text.is_empty() {
      text.push('\n');
    }
    for comment in self.comments.iter().flat_map(|comment| comment.lines()) {
      let _ = writeln!(text, "# {comment}");
    }
    if !self.head.is_empty() {
      let _ = writeln!(text, "{}", self.head);
    }
    for (key, value) in &self.entries {
      let line = format!("{} = {}", show_key(key), show(value));
      match value {
        Value::List(items) if line.len() > WIDTH || is_rules(key, items) => {
          let _ = writeln!(text, "{} = [", show_key(key));
          for item in items {
            let _ = writeln!(text, "  {},", show(item));
          }
          text.push_str("]\n");
        }
        _ => {
          let _ = writeln!(text, "{line}");
        }
      }
    }
    for child in &self.children {
      child.write(text);
    }
  }
}

/// Rules are easier to read below each other.
fn is_rules(key: &str, items: &[Value]) -> bool {
  key == "rules" && items.len() > 1
}

fn show_key(key: &str) -> String {
  let is_bare = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
  if !key.is_empty() && key.bytes().all(is_bare) {
    key.to_owned()
  } else {
    show_text(key)
  }
}

fn show(value: &Value) -> String {
  match value {
    Value::Text(text) => show_text(text),
    Value::Number(number) => number.to_string(),
    Value::Decimal(number) => format!("{number:?}"),
    Value::Yes(yes) => yes.to_string(),
    Value::List(items) => {
      let items: Vec<String> = items.iter().map(show).collect();
      format!("[{}]", items.join(", "))
    }
    Value::Table(entries) if entries.is_empty() => "{}".to_owned(),
    Value::Table(entries) => {
      let one = |(key, value): &(String, Value)| format!("{} = {}", show_key(key), show(value));
      let entries: Vec<String> = entries.iter().map(one).collect();
      format!("{{ {} }}", entries.join(", "))
    }
  }
}

fn show_text(text: &str) -> String {
  let is_plain = !text.contains(|letter: char| letter.is_control());
  // Between single quotes, a `\` stands for itself.
  if is_plain && text.contains(['\\', '"']) && !text.contains('\'') {
    return format!("'{text}'");
  }
  let mut shown = String::from("\"");
  for letter in text.chars() {
    match letter {
      '"' => shown.push_str("\\\""),
      '\\' => shown.push_str("\\\\"),
      '\n' => shown.push_str("\\n"),
      '\t' => shown.push_str("\\t"),
      '\r' => shown.push_str("\\r"),
      other if other.is_control() => {
        let _ = write!(shown, "\\u{:04X}", u32::from(other));
      }
      other => shown.push(other),
    }
  }
  shown.push('"');
  shown
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn what_is_written_reads_the_same() {
    for text in [
      "a",
      "a\"b",
      "a'b\"c\\",
      "\\.php$",
      "line\nline\t\r\u{1}",
      "é ☃",
    ] {
      let read: toml::Table = toml::from_str(&format!("a = {}", show_text(text))).expect(text);
      assert_eq!(read["a"].as_str(), Some(text));
    }
  }

  #[test]
  fn long_lists_and_rules_have_a_line_for_each_item() {
    let rule = |text: &str| table(vec![entry("when", text), entry("refuse", true)]);
    let mut section = Section::new(
      "[[a]]",
      "from here".to_owned(),
      vec![
        entry("b c", 1_u64),
        entry("rules", vec![rule("x"), rule("y")]),
        entry("list", vec!["one", "two"]),
      ],
    );
    section
      .children
      .push(Section::new("[[a.b]]", "and there".to_owned(), Vec::new()));
    let mut text = String::new();
    section.write(&mut text);
    let wanted = "# from here\n[[a]]\n\"b c\" = 1\nrules = [\n  { when = \"x\", refuse = true },\n  \
                  { when = \"y\", refuse = true },\n]\nlist = [\"one\", \"two\"]\n\n# and there\n[[a.b]]\n";
    assert_eq!(text, wanted);
  }
}
