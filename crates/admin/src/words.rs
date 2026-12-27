//! What the answers of the API say, for people at a terminal.

use std::fmt::Write;

use serde_json::Value;

use crate::show::table;

/// The answer to a command in words. What isn't known here stays as it is.
#[must_use]
pub fn in_words(command: &str, answer: &str) -> String {
  let Ok(value) = serde_json::from_str::<Value>(answer) else {
    return answer.to_owned();
  };
  let words = match command {
    "reload" | "return" | "server" => applied(&value),
    "save" => Some("the config that is in use is in the file now".to_owned()),
    "history" => value.as_array().map(|all| history(all)),
    "changes" => value.as_array().map(|all| lines(all, change)),
    "found" => value.as_array().map(|all| lines(all, found)),
    "table" => Some(entries(&value)),
    "purge" => number(&value, "purged").map(|count| match count {
      1 => "1 answer is gone".to_owned(),
      _ => format!("{count} answers are gone"),
    }),
    "sign-out" => number(&value, "ended").map(|count| match count {
      1 => "1 session is over".to_owned(),
      _ => format!("{count} sessions are over"),
    }),
    _ => None,
  };
  words.unwrap_or_else(|| answer.to_owned())
}

/// Such as `3 min ago`.
#[must_use]
pub fn ago(seconds: u64) -> String {
  match seconds {
    0 => "just now".to_owned(),
    1..60 => format!("{seconds} s ago"),
    60..3600 => format!("{} min ago", seconds / 60),
    3600..86400 => format!("{} h ago", seconds / 3600),
    _ => format!("{} days ago", seconds / 86400),
  }
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
  value.get(name).and_then(Value::as_str).unwrap_or_default()
}

fn number(value: &Value, name: &str) -> Option<u64> {
  value.get(name)?.as_u64()
}

fn applied(value: &Value) -> Option<String> {
  let mut out = format!("config {} is in use", number(value, "version")?);
  for note in value.get("notes")?.as_array()? {
    let _ = write!(out, "\n{}", note.as_str().unwrap_or_default());
  }
  Some(out)
}

fn history(all: &[Value]) -> String {
  let mut rows = vec![["CONFIG", "FROM", "WHEN"].map(str::to_owned).to_vec()];
  for one in all {
    rows.push(vec![
      number(one, "version").unwrap_or_default().to_string(),
      text(one, "from").to_owned(),
      ago(number(one, "seconds_ago").unwrap_or_default()),
    ]);
  }
  let mut out = String::new();
  table(&mut out, &rows);
  out.trim_end().to_owned()
}

fn entries(value: &Value) -> String {
  let Some(entries) = value.as_object() else {
    return value.to_string();
  };
  if entries.get("changed").is_some_and(Value::is_boolean) {
    return "changed, until the config is loaded again".to_owned();
  }
  let row = |(key, value): (&String, &Value)| {
    let value = value
      .as_str()
      .map_or_else(|| value.to_string(), str::to_owned);
    vec![key.clone(), value]
  };
  let rows: Vec<Vec<String>> = entries.iter().map(row).collect();
  let mut out = String::new();
  table(&mut out, &rows);
  out.trim_end().to_owned()
}

fn lines(all: &[Value], line: impl Fn(&Value) -> String) -> String {
  if all.is_empty() {
    return "nothing yet".to_owned();
  }
  let lines: Vec<String> = all.iter().map(line).collect();
  lines.join("\n")
}

fn change(one: &Value) -> String {
  let mut out = format!(
    "{}  {} ({}, {}) at {}: {}",
    text(one, "at"),
    text(one, "who"),
    text(one, "role"),
    text(one, "from"),
    text(one, "gateway"),
    text(one, "did"),
  );
  if let Some(why) = one.get("refused").and_then(Value::as_str) {
    let _ = write!(out, ", refused: {why}");
  } else if let Some(config) = number(one, "config") {
    let _ = write!(out, ", then config {config}");
  }
  out
}

fn found(one: &Value) -> String {
  let count = |name: &str| number(one, name).unwrap_or_default();
  format!(
    "{} times by {} clients at {}: {}\n  {} in {}: {:?}\n  if it was no attack: {}",
    count("count"),
    count("clients"),
    text(one, "path"),
    text(one, "reason"),
    text(one, "rule"),
    text(one, "place"),
    text(one, "sample"),
    text(one, "exception"),
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn says_which_config_is_in_use_with_the_notes() {
    let answer = r#"{"version":2,"notes":["the socket moves with the next start"]}"#;
    let words = "config 2 is in use\nthe socket moves with the next start";
    assert_eq!(in_words("reload", answer), words);
  }

  #[test]
  fn shows_the_history_as_a_table() {
    let answer = r#"[{"version":12,"from":"file","seconds_ago":0},
      {"version":9,"from":"sam","seconds_ago":7300}]"#;
    let words = "CONFIG  FROM  WHEN\n12      file  just now\n9       sam   2 h ago";
    assert_eq!(in_words("history", answer), words);
  }

  #[test]
  fn a_change_that_was_refused_says_why() {
    let answer = r#"[{"at":"2026-12-27T03:27:29Z","gateway":"a","who":"sam","role":"viewer",
      "from":"10.0.0.7","did":"PUT /config","refused":"only an admin may","config":3}]"#;
    let words = in_words("changes", answer);
    assert!(
      words.ends_with("PUT /config, refused: only an admin may"),
      "{words}"
    );
    assert_eq!(in_words("changes", "[]"), "nothing yet");
  }

  #[test]
  fn a_table_shows_its_entries_or_that_it_changed() {
    assert_eq!(
      in_words("table", r#"{"fr":"paris","de":"berlin"}"#),
      "fr  paris\nde  berlin"
    );
    let changed = in_words("table", r#"{"changed":true}"#);
    assert!(changed.starts_with("changed"));
  }

  #[test]
  fn leaves_what_it_does_not_know_as_it_is() {
    assert_eq!(in_words("status", "config 1"), "config 1");
    assert_eq!(in_words("reload", r#"{"else":1}"#), r#"{"else":1}"#);
    assert_eq!(in_words("purge", r#"{"purged":1}"#), "1 answer is gone");
  }
}
