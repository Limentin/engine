//! A chat request in the words of `OpenAI`, as a request of the Messages API.

use serde_json::{Map, Value, json};

use crate::object::Object;

/// The Messages API wants a number. This is enough for a long answer, and few models have less.
const ANSWER_TOKENS: u64 = 16_000;

/// Names that were read, so everything else is left out.
const KNOWN: [&str; 16] = [
  "model",
  "messages",
  "stream",
  "stream_options",
  "max_tokens",
  "max_completion_tokens",
  "stop",
  "tools",
  "tool_choice",
  "parallel_tool_calls",
  "response_format",
  "reasoning_effort",
  "user",
  "safety_identifier",
  "n",
  // For the other provider only, and without a trace in the answer.
  "store",
];

pub struct Translated {
  pub body: Value,
  /// What the other API can't say. The answer may be another one because of it.
  pub left_out: Vec<String>,
}

type Result<T> = std::result::Result<T, String>;

/// # Errors
/// When the request makes no sense, or something in it can't be said in the other words and an
/// answer without it would be wrong.
pub fn translate_request(chat: &Object, model: &str) -> Result<Translated> {
  let mut left_out: Vec<String> = chat
    .names()
    .filter(|name| !KNOWN.contains(name) && chat.raw(name) != Some("null"))
    .map(str::to_owned)
    .collect();
  if chat.get::<u64>("n").is_some_and(|count| count > 1) {
    return Err("this model gives one answer at a time, so n has to be 1".to_owned());
  }
  let messages: Vec<Value> = chat
    .get("messages")
    .ok_or("messages has to be a list of objects")?;
  let (system, messages) = conversation(&messages)?;
  let most = chat
    .get::<u64>("max_completion_tokens")
    .or_else(|| chat.get("max_tokens"));
  let mut body = json!({
    "model": model,
    "max_tokens": most.unwrap_or(ANSWER_TOKENS),
    "messages": messages,
  });
  let mut set = |name: &str, value: Value| {
    if let Some(body) = body.as_object_mut() {
      body.insert(name.to_owned(), value);
    }
  };
  if !system.is_empty() {
    set("system", system.into());
  }
  if chat.get("stream") == Some(true) {
    set("stream", true.into());
  }
  match chat.get::<Value>("stop") {
    Some(Value::String(stop)) => set("stop_sequences", json!([stop])),
    Some(Value::Array(stops)) => set("stop_sequences", stops.into()),
    _ => {}
  }
  let user = chat.get::<String>("safety_identifier");
  if let Some(user) = user.or_else(|| chat.get("user")) {
    set("metadata", json!({ "user_id": user }));
  }
  let mut output = Map::new();
  if let Some(effort) = chat.get::<String>("reasoning_effort") {
    let effort = match effort.as_str() {
      "none" | "minimal" => "low",
      other => other,
    };
    output.insert("effort".to_owned(), effort.into());
  }
  if let Some(format) = chat.get::<Value>("response_format") {
    match format.get("type").and_then(Value::as_str) {
      Some("json_schema") => {
        let schema = format.pointer("/json_schema/schema");
        let schema = schema.ok_or("response_format needs a schema")?;
        let format = json!({ "type": "json_schema", "schema": schema });
        output.insert("format".to_owned(), format);
      }
      Some("text") | None => {}
      Some(_) => left_out.push("response_format".to_owned()),
    }
  }
  if !output.is_empty() {
    set("output_config", output.into());
  }
  let tools: Vec<Value> = chat.get("tools").unwrap_or_default();
  if !tools.is_empty() {
    let tools: Result<Vec<Value>> = tools.iter().map(tool).collect();
    set("tools", tools?.into());
    let alone = chat.get("parallel_tool_calls") == Some(false);
    if let Some(choice) = choice(chat.get("tool_choice"), alone)? {
      set("tool_choice", choice);
    }
  }
  Ok(Translated { body, left_out })
}

fn text_of<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
  value.get(name)?.as_str()
}

fn tool(tool: &Value) -> Result<Value> {
  let function = tool.get("function").filter(|_| {
    let kind = text_of(tool, "type");
    kind.is_none_or(|kind| kind == "function")
  });
  let function = function.ok_or("this model only takes tools of the type function")?;
  let name = text_of(function, "name").ok_or("a tool has no name")?;
  let nothing = json!({ "type": "object", "properties": {} });
  let mut made = json!({
    "name": name,
    "input_schema": function.get("parameters").unwrap_or(&nothing),
  });
  if let Some(made) = made.as_object_mut() {
    for name in ["description", "strict"] {
      if let Some(value) = function.get(name).filter(|value| !value.is_null()) {
        made.insert(name.to_owned(), value.clone());
      }
    }
  }
  Ok(made)
}

fn choice(asked: Option<Value>, alone: bool) -> Result<Option<Value>> {
  let mut choice = match asked {
    None | Some(Value::Null) if !alone => return Ok(None),
    None | Some(Value::Null) => json!({ "type": "auto" }),
    Some(Value::String(word)) => match word.as_str() {
      "auto" => json!({ "type": "auto" }),
      "none" => return Ok(Some(json!({ "type": "none" }))),
      "required" => json!({ "type": "any" }),
      other => return Err(format!("tool_choice: {other:?} isn't known here")),
    },
    Some(other) => {
      let name = other.pointer("/function/name").and_then(Value::as_str);
      let name = name.ok_or("tool_choice has to name a function")?;
      json!({ "type": "tool", "name": name })
    }
  };
  if alone && let Some(choice) = choice.as_object_mut() {
    choice.insert("disable_parallel_tool_use".to_owned(), true.into());
  }
  Ok(Some(choice))
}

/// The instructions, which come first over there, and the turns. Turns of one side that follow
/// each other become one.
fn conversation(messages: &[Value]) -> Result<(Vec<Value>, Vec<Value>)> {
  let mut system = Vec::new();
  let mut turns: Vec<(&str, Vec<Value>)> = Vec::new();
  for message in messages {
    let role = text_of(message, "role").ok_or("a message has no role")?;
    let content = message.get("content").unwrap_or(&Value::Null);
    let (side, blocks) = match role {
      "system" | "developer" => {
        system.extend(blocks(content)?);
        continue;
      }
      "user" => ("user", blocks(content)?),
      "assistant" => {
        let mut said = blocks(content)?;
        let calls = message.get("tool_calls").and_then(Value::as_array);
        for call in calls.into_iter().flatten() {
          said.push(tool_use(call)?);
        }
        ("assistant", said)
      }
      "tool" => {
        let id = text_of(message, "tool_call_id").ok_or("a tool message has no tool_call_id")?;
        let result = json!({
          "type": "tool_result",
          "tool_use_id": id,
          "content": blocks(content)?,
        });
        ("user", vec![result])
      }
      other => return Err(format!("the role {other:?} isn't known here")),
    };
    if blocks.is_empty() {
      continue;
    }
    match turns.last_mut() {
      Some((last, all)) if *last == side => all.extend(blocks),
      _ => turns.push((side, blocks)),
    }
  }
  let turns = turns.into_iter();
  let turns = turns.map(|(role, content)| json!({ "role": role, "content": content }));
  Ok((system, turns.collect()))
}

fn tool_use(call: &Value) -> Result<Value> {
  let id = text_of(call, "id").ok_or("a tool call has no id")?;
  let function = call.get("function").ok_or("a tool call has no function")?;
  let name = text_of(function, "name").ok_or("a tool call has no name")?;
  let input = match text_of(function, "arguments").unwrap_or("") {
    "" => json!({}),
    text => serde_json::from_str(text)
      .map_err(|_| format!("the arguments of the tool call {id} are no JSON"))?,
  };
  Ok(json!({ "type": "tool_use", "id": id, "name": name, "input": input }))
}

fn blocks(content: &Value) -> Result<Vec<Value>> {
  let text = |text: &str| (!text.is_empty()).then(|| json!({ "type": "text", "text": text }));
  match content {
    Value::Null => Ok(Vec::new()),
    Value::String(one) => Ok(text(one).into_iter().collect()),
    Value::Array(parts) => {
      let mut blocks = Vec::new();
      for part in parts {
        match text_of(part, "type").unwrap_or("") {
          "text" => blocks.extend(text(text_of(part, "text").unwrap_or(""))),
          "refusal" => blocks.extend(text(text_of(part, "refusal").unwrap_or(""))),
          "image_url" => {
            let url = part.pointer("/image_url/url").and_then(Value::as_str);
            let source = source(url.ok_or("an image has no url")?);
            blocks.push(json!({ "type": "image", "source": source }));
          }
          "file" => {
            let data = part.pointer("/file/file_data").and_then(Value::as_str);
            let data = data.ok_or("a file has to be in the request itself, as file_data")?;
            blocks.push(json!({ "type": "document", "source": source(data) }));
          }
          other => {
            return Err(format!(
              "this model can't take content of the type {other:?}"
            ));
          }
        }
      }
      Ok(blocks)
    }
    _ => Err("content has to be a text or a list".to_owned()),
  }
}

/// `data:image/png;base64,…` or an address.
fn source(url: &str) -> Value {
  let data = url.strip_prefix("data:");
  match data.and_then(|data| data.split_once(";base64,")) {
    Some((kind, data)) => json!({ "type": "base64", "media_type": kind, "data": data }),
    None => json!({ "type": "url", "url": url }),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn translate(chat: &Value) -> Result<Translated> {
    let object = Object::parse(chat.to_string().as_bytes()).expect("an object");
    translate_request(&object, "other-model")
  }

  #[test]
  fn a_conversation_with_tools_means_the_same() {
    let chat = json!({
      "model": "chat", "stream": true, "max_completion_tokens": 500, "stop": "END",
      "temperature": 0.2, "seed": null, "user": "u1", "reasoning_effort": "minimal",
      "parallel_tool_calls": false,
      "messages": [
        {"role": "system", "content": "Be kind."},
        {"role": "user", "content": [
          {"type": "text", "text": "What is this?"},
          {"type": "image_url", "image_url": {"url": "data:image/png;base64,QUJD"}},
          {"type": "image_url", "image_url": {"url": "https://img.test/a.png"}},
        ]},
        {"role": "assistant", "content": null, "tool_calls": [
          {"id": "c1", "type": "function", "function": {"name": "look", "arguments": "{\"a\":1}"}},
          {"id": "c2", "type": "function", "function": {"name": "look", "arguments": ""}},
        ]},
        {"role": "tool", "tool_call_id": "c1", "content": "a cat"},
        {"role": "tool", "tool_call_id": "c2", "content": "a dog"},
        {"role": "developer", "content": "Be brief."},
      ],
      "tools": [{"type": "function", "function": {
        "name": "look", "description": "Looks.", "strict": true,
        "parameters": {"type": "object", "properties": {"a": {"type": "integer"}}}}}],
    });
    let translated = translate(&chat).expect("a request");
    let expected = json!({
      "model": "other-model", "stream": true, "max_tokens": 500, "stop_sequences": ["END"],
      "metadata": {"user_id": "u1"}, "output_config": {"effort": "low"},
      "system": [{"type": "text", "text": "Be kind."}, {"type": "text", "text": "Be brief."}],
      "messages": [
        {"role": "user", "content": [
          {"type": "text", "text": "What is this?"},
          {"type": "image", "source":
            {"type": "base64", "media_type": "image/png", "data": "QUJD"}},
          {"type": "image", "source": {"type": "url", "url": "https://img.test/a.png"}},
        ]},
        {"role": "assistant", "content": [
          {"type": "tool_use", "id": "c1", "name": "look", "input": {"a": 1}},
          {"type": "tool_use", "id": "c2", "name": "look", "input": {}},
        ]},
        {"role": "user", "content": [
          {"type": "tool_result", "tool_use_id": "c1",
            "content": [{"type": "text", "text": "a cat"}]},
          {"type": "tool_result", "tool_use_id": "c2",
            "content": [{"type": "text", "text": "a dog"}]},
        ]},
      ],
      "tools": [{"name": "look", "description": "Looks.", "strict": true,
        "input_schema": {"type": "object", "properties": {"a": {"type": "integer"}}}}],
      "tool_choice": {"type": "auto", "disable_parallel_tool_use": true},
    });
    assert_eq!(translated.body, expected);
    assert_eq!(translated.left_out, ["temperature"]);
  }

  #[test]
  fn choices_and_formats_have_other_names() {
    let ask = |more: &Value| {
      let mut chat = json!({"messages": [{"role": "user", "content": "hi"}],
        "tools": [{"type": "function", "function": {"name": "f"}}]});
      let more = more.as_object().expect("an object").clone();
      chat.as_object_mut().expect("an object").extend(more);
      translate(&chat).expect("a request")
    };
    let named = json!({"tool_choice": {"type": "function", "function": {"name": "f"}}});
    let choice = |more: &Value| ask(more).body["tool_choice"].clone();
    assert_eq!(choice(&named), json!({"type": "tool", "name": "f"}));
    let any = json!({"type": "any"});
    assert_eq!(choice(&json!({"tool_choice": "required"})), any);
    assert_eq!(choice(&json!({})), Value::Null);
    assert_eq!(ask(&json!({})).body["max_tokens"], ANSWER_TOKENS);
    let format = json!({"response_format": {"type": "json_schema",
      "json_schema": {"name": "x", "schema": {"type": "object"}}}});
    let expected = json!({"format": {"type": "json_schema", "schema": {"type": "object"}}});
    assert_eq!(ask(&format).body["output_config"], expected);
    let format = json!({"response_format": {"type": "json_object"}});
    assert_eq!(ask(&format).left_out, ["response_format"]);
  }

  #[test]
  fn what_can_not_be_said_is_refused() {
    let user = json!([{"role": "user", "content": "hi"}]);
    assert!(translate(&json!({"messages": user, "n": 1})).is_ok());
    for bad in [
      json!({"messages": user, "n": 2}),
      json!({"messages": "hi"}),
      json!({}),
      json!({"messages": [{"content": "hi"}]}),
      json!({"messages": [{"role": "robot", "content": "hi"}]}),
      json!({"messages": [{"role": "user", "content": 5}]}),
      json!({"messages": [{"role": "user", "content": [{"type": "input_audio"}]}]}),
      json!({"messages": [{"role": "tool", "content": "x"}]}),
      json!({"messages": [{"role": "assistant", "tool_calls": [
        {"id": "a", "function": {"name": "f", "arguments": "{"}}]}]}),
      json!({"messages": user, "tools": [{"type": "web_search"}]}),
      json!({"messages": user, "tools": [{"function": {"name": "f"}}], "tool_choice": "maybe"}),
    ] {
      assert!(translate(&bad).is_err(), "{bad}");
    }
  }
}
