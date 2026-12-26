use serde_json::Value;

use crate::events::Event;
use crate::tokens::Tokens;

/// What one event of a stream is about, whoever sends it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Said {
  /// Nothing that a person would see.
  Nothing,
  /// A part of the answer, with the length of its text in bytes.
  Word(usize),
  /// Only the number of tokens, at the end of a chat.
  Usage,
  /// The provider gives up, for this reason.
  Trouble(String),
}

/// Listens to a stream, and counts along.
pub fn listen(event: &Event, tokens: &mut Tokens) -> Said {
  let Ok(data) = serde_json::from_str::<Value>(&event.data) else {
    return Said::Nothing;
  };
  let has_usage = tokens.learn(&data);
  let text = |path: &str| data.pointer(path).and_then(Value::as_str);
  let kind = text("/type").unwrap_or("");
  let error = [data.get("error"), data.pointer("/response/error")];
  let error = error.into_iter().flatten().find(|error| !error.is_null());
  if error.is_some() || matches!(kind, "error" | "response.failed") {
    let why = error.and_then(|error| error.get("message").or(Some(error)));
    let why = why.or(data.get("message")).map(|why| match why {
      Value::String(why) => why.clone(),
      other => other.to_string(),
    });
    return Said::Trouble(why.unwrap_or_else(|| "no reason".to_owned()));
  }
  if let Some(choices) = data.get("choices").and_then(Value::as_array) {
    if choices.is_empty() && has_usage {
      return Said::Usage;
    }
    let words = choices.iter().filter_map(word_of);
    return words.reduce(|a, b| a + b).map_or(Said::Nothing, Said::Word);
  }
  let length = |paths: &[&str]| {
    let mut paths = paths.iter();
    paths.find_map(|path| text(path)).map_or(0, str::len)
  };
  match kind {
    "content_block_start"
    | "message_stop"
    | "response.completed"
    | "response.incomplete"
    | "response.output_item.added" => Said::Word(0),
    "content_block_delta" => Said::Word(length(&[
      "/delta/text",
      "/delta/partial_json",
      "/delta/thinking",
    ])),
    kind if kind.starts_with("response.") && kind.ends_with(".delta") => {
      Said::Word(length(&["/delta"]))
    }
    _ => Said::Nothing,
  }
}

/// `None` as long as a choice only has a role.
fn word_of(choice: &Value) -> Option<usize> {
  let text = |value: Option<&Value>| value.and_then(Value::as_str).map_or(0, str::len);
  let delta = choice.get("delta");
  let part = |name: &str| delta.and_then(|delta| delta.get(name));
  let mut length = text(choice.get("text"));
  for name in ["content", "refusal", "reasoning", "reasoning_content"] {
    length += text(part(name));
  }
  let calls = part("tool_calls").and_then(Value::as_array);
  for call in calls.into_iter().flatten() {
    // A call without arguments counts too.
    length += text(call.pointer("/function/arguments")).max(1);
  }
  let has_ended = choice.get("finish_reason").is_some_and(Value::is_string);
  (length > 0 || has_ended).then_some(length)
}

#[cfg(test)]
mod tests {
  use bytes::Bytes;

  use super::*;

  #[test]
  fn hears_the_first_word_in_every_api() {
    let trouble = |why: &str| Said::Trouble(why.to_owned());
    let cases = [
      ("[DONE]", Said::Nothing),
      (
        r#"{"choices":[{"delta":{"role":"assistant","content":""}}]}"#,
        Said::Nothing,
      ),
      (
        r#"{"choices":[{"delta":{"content":"Hi"},"finish_reason":null}]}"#,
        Said::Word(2),
      ),
      (
        r#"{"choices":[{"delta":{"reasoning_content":"Hmm"}}]}"#,
        Said::Word(3),
      ),
      (
        r#"{"choices":[{"delta":{"tool_calls":[{"function":{"name":"f"}}]}}]}"#,
        Said::Word(1),
      ),
      (r#"{"choices":[{"text":"Hi","index":0}]}"#, Said::Word(2)),
      (
        r#"{"choices":[{"delta":{},"finish_reason":"stop"}]}"#,
        Said::Word(0),
      ),
      (r#"{"choices":[],"usage":{"prompt_tokens":3}}"#, Said::Usage),
      (
        r#"{"choices":[],"prompt_filter_results":[]}"#,
        Said::Nothing,
      ),
      (r#"{"error":{"message":"busy","code":1}}"#, trouble("busy")),
      (
        r#"{"type":"error","error":{"type":"overloaded_error","message":"busy"}}"#,
        trouble("busy"),
      ),
      (r#"{"type":"message_start","message":{}}"#, Said::Nothing),
      (r#"{"type":"ping"}"#, Said::Nothing),
      (
        r#"{"type":"content_block_start","content_block":{"type":"text"}}"#,
        Said::Word(0),
      ),
      (
        r#"{"type":"content_block_delta","delta":{"text":"Hi"}}"#,
        Said::Word(2),
      ),
      (
        r#"{"type":"response.created","response":{"error":null}}"#,
        Said::Nothing,
      ),
      (
        r#"{"type":"response.output_text.delta","delta":"Hi"}"#,
        Said::Word(2),
      ),
      (
        r#"{"type":"response.failed","response":{"error":{"message":"no"}}}"#,
        trouble("no"),
      ),
    ];
    for (data, expected) in cases {
      let event = Event {
        raw: Bytes::new(),
        name: String::new(),
        data: data.to_owned(),
      };
      assert_eq!(listen(&event, &mut Tokens::default()), expected, "{data}");
    }
  }
}
