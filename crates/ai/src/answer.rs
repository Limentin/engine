//! An answer of the Messages API in the words of a chat completion, whole or as a stream.

use bytes::Bytes;
use serde_json::{Value, json};

use crate::events::Event;
use crate::tokens::Tokens;

fn text_of<'a>(value: &'a Value, path: &str) -> &'a str {
  value.pointer(path).and_then(Value::as_str).unwrap_or("")
}

fn why_it_ended(reason: &str) -> &'static str {
  match reason {
    "max_tokens" | "model_context_window_exceeded" => "length",
    "tool_use" => "tool_calls",
    // Nothing of such an answer may be used, its tool calls least of all.
    "refusal" | "schema_enforcement_failed" => "content_filter",
    _ => "stop",
  }
}

fn usage_of(tokens: Tokens) -> Value {
  json!({
    "prompt_tokens": tokens.input,
    "completion_tokens": tokens.output,
    "total_tokens": tokens.all(),
    "prompt_tokens_details": { "cached_tokens": tokens.cached },
  })
}

/// `now` is in seconds since 1970.
#[must_use]
pub fn translate_answer(message: &Value, now: u64) -> Value {
  let blocks = message.get("content").and_then(Value::as_array);
  let (mut text, mut calls) = (String::new(), Vec::new());
  for block in blocks.into_iter().flatten() {
    match text_of(block, "/type") {
      "text" => text.push_str(text_of(block, "/text")),
      "tool_use" => calls.push(json!({
        "id": text_of(block, "/id"),
        "type": "function",
        "function": {
          "name": text_of(block, "/name"),
          "arguments": block.get("input").map(Value::to_string).unwrap_or_default(),
        },
      })),
      _ => {}
    }
  }
  let mut tokens = Tokens::default();
  tokens.learn(message);
  let content = if text.is_empty() && !calls.is_empty() {
    Value::Null
  } else {
    text.into()
  };
  let mut said = json!({ "role": "assistant", "content": content, "refusal": null });
  if !calls.is_empty()
    && let Some(said) = said.as_object_mut()
  {
    said.insert("tool_calls".to_owned(), calls.into());
  }
  json!({
    "id": text_of(message, "/id"),
    "object": "chat.completion",
    "created": now,
    "model": text_of(message, "/model"),
    "choices": [{
      "index": 0,
      "message": said,
      "logprobs": null,
      "finish_reason": why_it_ended(text_of(message, "/stop_reason")),
    }],
    "usage": usage_of(tokens),
  })
}

#[must_use]
pub fn translate_error(error: &Value) -> Value {
  let message = text_of(error, "/error/message");
  let message = if message.is_empty() {
    "the provider gave no reason"
  } else {
    message
  };
  json!({ "error": {
    "message": message,
    "type": text_of(error, "/error/type"),
    "param": null,
    "code": null,
  } })
}

/// Turns the events of Messages into chunks, one after the other.
pub struct Stream {
  now: u64,
  /// Whether the client wants the tokens at the end.
  wants_usage: bool,
  id: String,
  model: String,
  tokens: Tokens,
  /// The tool call that is being written.
  call: usize,
  calls: usize,
  reason: &'static str,
}

impl Stream {
  #[must_use]
  pub fn new(now: u64, wants_usage: bool) -> Self {
    Self {
      now,
      wants_usage,
      id: String::new(),
      model: String::new(),
      tokens: Tokens::default(),
      call: 0,
      calls: 0,
      reason: "stop",
    }
  }

  /// What the client gets for one event. Often nothing.
  pub fn translate(&mut self, event: &Event) -> Bytes {
    let Ok(data) = serde_json::from_str::<Value>(&event.data) else {
      return Bytes::new();
    };
    self.tokens.learn(&data);
    let delta = match text_of(&data, "/type") {
      "message_start" => {
        text_of(&data, "/message/id").clone_into(&mut self.id);
        text_of(&data, "/message/model").clone_into(&mut self.model);
        json!({ "role": "assistant", "content": "" })
      }
      "content_block_start" if text_of(&data, "/content_block/type") == "tool_use" => {
        self.call = self.calls;
        self.calls += 1;
        json!({ "tool_calls": [{
          "index": self.call,
          "id": text_of(&data, "/content_block/id"),
          "type": "function",
          "function": { "name": text_of(&data, "/content_block/name"), "arguments": "" },
        }] })
      }
      "content_block_delta" => match text_of(&data, "/delta/type") {
        "text_delta" => json!({ "content": text_of(&data, "/delta/text") }),
        "input_json_delta" => json!({ "tool_calls": [{
          "index": self.call,
          "function": { "arguments": text_of(&data, "/delta/partial_json") },
        }] }),
        _ => return Bytes::new(),
      },
      "message_delta" => {
        let reason = text_of(&data, "/delta/stop_reason");
        if !reason.is_empty() {
          self.reason = why_it_ended(reason);
        }
        return Bytes::new();
      }
      "message_stop" => return self.end(),
      "error" => return write(&translate_error(&data)).into(),
      _ => return Bytes::new(),
    };
    write(&self.chunk(&json!([{ "index": 0, "delta": delta, "finish_reason": null }]))).into()
  }

  fn chunk(&self, choices: &Value) -> Value {
    json!({
      "id": self.id,
      "object": "chat.completion.chunk",
      "created": self.now,
      "model": self.model,
      "choices": choices,
    })
  }

  fn end(&self) -> Bytes {
    let last = json!([{ "index": 0, "delta": {}, "finish_reason": self.reason }]);
    let mut text = write(&self.chunk(&last));
    if self.wants_usage {
      let mut chunk = self.chunk(&json!([]));
      if let Some(chunk) = chunk.as_object_mut() {
        chunk.insert("usage".to_owned(), usage_of(self.tokens));
      }
      text.push_str(&write(&chunk));
    }
    text.push_str("data: [DONE]\n\n");
    text.into()
  }
}

fn write(chunk: &Value) -> String {
  format!("data: {chunk}\n\n")
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_whole_answer_means_the_same() {
    let message = json!({
      "id": "msg_1", "type": "message", "role": "assistant", "model": "m",
      "content": [
        {"type": "thinking", "thinking": "hm", "signature": "x"},
        {"type": "text", "text": "Let me "}, {"type": "text", "text": "look."},
        {"type": "tool_use", "id": "t1", "name": "look", "input": {"a": 1}},
      ],
      "stop_reason": "tool_use",
      "usage": {"input_tokens": 5, "cache_read_input_tokens": 3, "output_tokens": 2},
    });
    let answer = translate_answer(&message, 77);
    let choice = &answer["choices"][0];
    assert_eq!(choice["finish_reason"], "tool_calls");
    assert_eq!(choice["message"]["content"], "Let me look.");
    let expected = json!([{"id": "t1", "type": "function",
      "function": {"name": "look", "arguments": "{\"a\":1}"}}]);
    assert_eq!(choice["message"]["tool_calls"], expected);
    let expected = json!({"prompt_tokens": 8, "completion_tokens": 2, "total_tokens": 10,
      "prompt_tokens_details": {"cached_tokens": 3}});
    assert_eq!(answer["usage"], expected);
    let nothing = translate_answer(&json!({}), 77);
    assert_eq!(nothing["choices"][0]["message"]["content"], "");
  }

  fn run(events: &[Value], wants_usage: bool) -> Vec<Value> {
    let mut stream = Stream::new(77, wants_usage);
    let mut text = Vec::new();
    for data in events {
      let data = data.to_string();
      let event = Event {
        raw: Bytes::new(),
        name: String::new(),
        data,
      };
      text.extend(stream.translate(&event));
    }
    let text = String::from_utf8(text).expect("text");
    let chunks = text.split_terminator("\n\n").map(|chunk| {
      let data = chunk.strip_prefix("data: ").expect("data");
      serde_json::from_str(data).unwrap_or_else(|_| data.into())
    });
    chunks.collect()
  }

  #[test]
  fn a_stream_means_the_same() {
    let events = [
      json!({"type": "message_start", "message": {"id": "msg_1", "model": "m",
        "usage": {"input_tokens": 5, "output_tokens": 1}}}),
      json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text"}}),
      json!({"type": "ping"}),
      json!({"type": "content_block_delta", "index": 0,
        "delta": {"type": "text_delta", "text": "Hi"}}),
      json!({"type": "content_block_stop", "index": 0}),
      json!({"type": "content_block_start", "index": 1,
        "content_block": {"type": "tool_use", "id": "t1", "name": "look"}}),
      json!({"type": "content_block_delta", "index": 1,
        "delta": {"type": "input_json_delta", "partial_json": "{}"}}),
      json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"},
        "usage": {"output_tokens": 9}}),
      json!({"type": "message_stop"}),
    ];
    let chunks = run(&events, true);
    let deltas: Vec<_> = chunks
      .iter()
      .map(|chunk| chunk["choices"][0]["delta"].clone())
      .collect();
    let expected = [
      json!({"role": "assistant", "content": ""}),
      json!({"content": "Hi"}),
      json!({"tool_calls": [{"index": 0, "id": "t1", "type": "function",
        "function": {"name": "look", "arguments": ""}}]}),
      json!({"tool_calls": [{"index": 0, "function": {"arguments": "{}"}}]}),
      json!({}),
      Value::Null,
      Value::Null,
    ];
    assert_eq!(deltas, expected);
    assert!(chunks[..6].iter().all(|chunk| chunk["id"] == "msg_1"));
    assert_eq!(chunks[4]["choices"][0]["finish_reason"], "tool_calls");
    assert_eq!(chunks[5]["usage"]["total_tokens"], 14);
    assert_eq!(chunks[6], "[DONE]");
    // Nobody gets numbers without asking.
    assert_eq!(run(&events, false).len(), 6);
  }

  #[test]
  fn an_error_in_the_middle_is_told() {
    let error = json!({"type": "error", "error": {"type": "overloaded_error", "message": "busy"}});
    let chunks = run(&[error, json!(5), json!({"type": "new"})], false);
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0]["error"]["message"], "busy");
  }
}
