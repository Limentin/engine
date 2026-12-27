//! Requests of the Model Context Protocol: which tool is called, and which ones a client hears of.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Bytes, BytesMut};
use serde_json::{Value, json};

use crate::events::Events;
use crate::object::{Object, is_like};

/// The numbers of the protocol for a request that nobody can answer like this.
const HEADERS_DIFFER: i32 = -32020;
const INVALID_PARAMS: i32 = -32602;
const INVALID_REQUEST: i32 = -32600;
/// Of a list of tools.
const LARGEST_LIST: usize = 8 * 1024 * 1024;

/// What a client wants from a server.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Call {
  pub method: String,
  /// Of a tool, a prompt or a resource.
  pub name: Option<String>,
  /// As it was written.
  pub id: String,
}

/// A refusal in the words of the protocol.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Refusal {
  pub status: u16,
  pub body: Bytes,
}

fn refuse(status: u16, id: &str, code: i32, message: &str) -> Refusal {
  let id = if id.is_empty() { "null" } else { id };
  let error = json!({ "code": code, "message": message });
  let body = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{error}}}");
  Refusal {
    status,
    body: body.into(),
  }
}

/// What the client hears about a tool that it may not use. The same as if there were none.
#[must_use]
pub fn refuse_call(call: &Call) -> Refusal {
  let name = call.name.as_deref().unwrap_or("");
  refuse(
    200,
    &call.id,
    INVALID_PARAMS,
    &format!("Unknown tool: {name}"),
  )
}

/// Reads one message. The headers say the same since the version of July 2026, for those who don't
/// read bodies. They are only compared, because an old server doesn't look at them.
///
/// # Errors
/// When the body can't be read, or a header says something else.
pub fn call_of(
  body: &[u8],
  method_header: Option<&str>,
  name_header: Option<&str>,
) -> Result<Call, Refusal> {
  let bad = |message: &str| refuse(400, "", INVALID_REQUEST, message);
  let object = Object::parse(body).map_err(|why| bad(&why))?;
  // Another reader could take `Method` for the method, and we would have seen none.
  let is_odd = |object: &Object, known: &[&str]| {
    let mut names = object.names();
    names.any(|name| {
      known
        .iter()
        .any(|known| name != *known && is_like(name, known))
    })
  };
  let odd = "a name has large letters where it must not";
  if is_odd(&object, &["jsonrpc", "id", "method", "params"]) {
    return Err(bad(odd));
  }
  let id = object.raw("id").unwrap_or("").to_owned();
  // Notifications have a method too. Without one, it is an answer to the server.
  let method = object.get::<String>("method");
  if method.is_none() && object.raw("method").is_some() {
    return Err(bad("the method is no text"));
  }
  let name = match object.raw("params") {
    Some(params) if params.starts_with('{') => {
      let params = Object::parse(params.as_bytes()).map_err(|why| bad(&why))?;
      let field = match method.as_deref() {
        Some(method) if method.starts_with("resources/") => "uri",
        _ => "name",
      };
      if is_odd(&params, &[field]) {
        return Err(bad(odd));
      }
      params.get::<String>(field)
    }
    _ => None,
  };
  let call = Call {
    method: method.unwrap_or_default(),
    name,
    id,
  };
  let differs = |what: &str| {
    let message = format!("Header mismatch: {what} says something else than the body");
    refuse(400, &call.id, HEADERS_DIFFER, &message)
  };
  if method_header.is_some_and(|said| said != call.method) {
    return Err(differs("Mcp-Method"));
  }
  if let Some(said) = name_header
    && decode(said).as_deref() != call.name.as_deref()
  {
    return Err(differs("Mcp-Name"));
  }
  Ok(call)
}

/// What isn't plain text in a header comes as `=?base64?…?=`.
fn decode(value: &str) -> Option<String> {
  let packed = value.strip_prefix("=?base64?");
  match packed.and_then(|packed| packed.strip_suffix("?=")) {
    None => Some(value.to_owned()),
    Some(packed) => String::from_utf8(STANDARD.decode(packed).ok()?).ok(),
  }
}

/// The tools that somebody may use. A `*` stands for any text.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Tools {
  pub allow: Vec<String>,
  pub deny: Vec<String>,
}

impl Tools {
  #[must_use]
  pub fn permit(&self, name: &str) -> bool {
    let is_in = |list: &[String]| list.iter().any(|pattern| fits(pattern, name));
    is_in(&self.allow) && !is_in(&self.deny)
  }
}

fn fits(pattern: &str, name: &str) -> bool {
  let mut parts = pattern.split('*');
  let Some(rest) = parts.next().and_then(|first| name.strip_prefix(first)) else {
    return false;
  };
  let mut rest = rest;
  let mut parts = parts.peekable();
  if parts.peek().is_none() {
    return rest.is_empty();
  }
  while let Some(part) = parts.next() {
    if parts.peek().is_none() {
      return rest.ends_with(part);
    }
    match rest.find(part).and_then(|at| rest.get(at + part.len()..)) {
      Some(left) => rest = left,
      None => return false,
    }
  }
  true
}

/// How the answer to `tools/list` is written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kinds {
  Json,
  Events,
}

/// Takes the tools out of a list that the client may not use.
pub struct ToolList {
  tools: Tools,
  kind: Kinds,
  events: Events,
}

impl ToolList {
  #[must_use]
  pub fn new(tools: Tools, kind: Kinds) -> Self {
    Self {
      tools,
      kind,
      events: Events::new(LARGEST_LIST),
    }
  }

  /// What can go on to the client.
  ///
  /// # Errors
  /// When the list is longer than anybody can use.
  pub fn add(&mut self, piece: &[u8]) -> Result<Bytes, String> {
    self.events.add(piece);
    let mut out = BytesMut::new();
    if self.kind == Kinds::Events {
      while let Some(event) = self.events.next() {
        match self.without(event.data.as_bytes()) {
          Some(data) => {
            let name = &event.name;
            if !name.is_empty() {
              out.extend_from_slice(format!("event: {name}\n").as_bytes());
            }
            out.extend_from_slice(format!("data: {data}\n\n").as_bytes());
          }
          None => out.extend_from_slice(&event.raw),
        }
      }
    }
    if self.events.is_too_long() {
      return Err("the list of tools is too long".to_owned());
    }
    Ok(out.freeze())
  }

  /// The rest, when nothing more comes. An event that isn't whole counts for nothing.
  pub fn end(&mut self) -> Bytes {
    let rest = self.events.take_rest();
    match self.kind {
      Kinds::Events => Bytes::new(),
      Kinds::Json => self.without(&rest).map_or(rest, Bytes::from),
    }
  }

  /// `None`: it isn't about tools.
  fn without(&self, message: &[u8]) -> Option<String> {
    let mut message: Value = serde_json::from_slice(message).ok()?;
    let list = message.pointer_mut("/result/tools")?.as_array_mut()?;
    list.retain(|tool| {
      let name = tool.get("name").and_then(Value::as_str);
      name.is_some_and(|name| self.tools.permit(name))
    });
    Some(message.to_string())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const CALL: &str =
    r#"{"jsonrpc":"2.0","id":"7","method":"tools/call","params":{"name":"get_x"}}"#;

  #[test]
  fn reads_who_is_called() {
    let call = call_of(CALL.as_bytes(), None, None).expect("a call");
    assert_eq!(call.method, "tools/call");
    assert_eq!(call.name.as_deref(), Some("get_x"));
    let refusal = refuse_call(&call);
    let said: Value = serde_json::from_slice(&refusal.body).expect("JSON");
    assert_eq!(
      (&said["id"], &said["error"]["code"]),
      (&json!("7"), &json!(-32602))
    );
    let read = br#"{"id":1,"method":"resources/read","params":{"uri":"file:///a","name":"b"}}"#;
    let read = call_of(read, None, None).expect("a call");
    assert_eq!(read.name.as_deref(), Some("file:///a"));
    let answer = call_of(br#"{"id":1,"result":{}}"#, None, None).expect("an answer");
    assert_eq!(answer.method, "");
  }

  #[test]
  fn two_names_for_one_call_are_refused() {
    let call = |method, name| call_of(CALL.as_bytes(), method, name);
    assert!(call(Some("tools/call"), Some("get_x")).is_ok());
    assert!(call(None, Some("=?base64?Z2V0X3g=?=")).is_ok());
    for (method, name) in [
      (Some("tools/list"), None),
      (None, Some("get_y")),
      (None, Some("=?base64?!?=")),
    ] {
      let refusal = call(method, name).expect_err("a refusal");
      assert_eq!(refusal.status, 400);
      assert!(refusal.body.windows(6).any(|part| part == b"-32020"));
    }
    for bad in [
      r#"{"method":"tools/call","params":{"name":"a","name":"b"}}"#,
      r#"{"method":"a","method":"tools/call"}"#,
      r#"{"method":5}"#,
      r#"[{"method":"tools/call"}]"#,
      "",
    ] {
      assert!(call_of(bad.as_bytes(), None, None).is_err(), "{bad}");
    }
  }

  #[test]
  fn a_name_that_only_some_readers_know_is_refused() {
    for odd in [
      r#"{"id":1,"Method":"tools/call","params":{"name":"drop"}}"#,
      r#"{"id":1,"method":"ping","METHOD":"tools/call","params":{"name":"drop"}}"#,
      r#"{"id":1,"method":"tools/call","Params":{"name":"drop"}}"#,
      r#"{"id":1,"method":"tools/call","paramſ":{"name":"drop"}}"#,
      r#"{"id":1,"method":"tools/call","params":{"name":"get_x","Name":"drop"}}"#,
    ] {
      assert!(call_of(odd.as_bytes(), None, None).is_err(), "{odd}");
    }
    // What a tool gets is its own business.
    let good = r#"{"id":1,"method":"tools/call","params":{"name":"a","arguments":{"Name":"b"}}}"#;
    assert!(call_of(good.as_bytes(), None, None).is_ok());
  }

  #[test]
  fn a_star_stands_for_any_text() {
    for (pattern, name, expected) in [
      ("get_*", "get_x", true),
      ("get_*", "set_x", false),
      ("*", "", true),
      ("a*b*c", "axxbyyc", true),
      ("a*b*c", "acb", false),
      ("ab*b", "ab", false),
      ("get", "get_x", false),
      ("get", "get", true),
      ("*_x", "get_x", true),
    ] {
      assert_eq!(fits(pattern, name), expected, "{pattern} {name}");
    }
    let tools = Tools {
      allow: vec!["*".to_owned()],
      deny: vec!["delete_*".to_owned()],
    };
    assert!(tools.permit("get_x") && !tools.permit("delete_x"));
  }

  #[test]
  fn a_list_only_has_what_may_be_used() {
    let tools = Tools {
      allow: vec!["get_*".to_owned()],
      deny: Vec::new(),
    };
    let list = json!({"id": 1, "result": {"tools": [{"name": "get_x"}, {"name": "drop"}, {}],
      "nextCursor": "b"}});
    let expected = json!({"id": 1, "result": {"tools": [{"name": "get_x"}], "nextCursor": "b"}});
    let text = list.to_string();
    for cut in 0..text.len() {
      let (one, two) = text.as_bytes().split_at(cut);
      let mut body = ToolList::new(tools.clone(), Kinds::Json);
      assert!(body.add(one).expect("nothing yet").is_empty());
      assert!(body.add(two).expect("nothing yet").is_empty());
      let read: Value = serde_json::from_slice(&body.end()).expect("JSON");
      assert_eq!(read, expected);
    }
    let mut stream = ToolList::new(tools.clone(), Kinds::Events);
    let text = format!(": hi\n\nevent: message\ndata: {text}\n\ndata: {{\"tools\"");
    let out = stream.add(text.as_bytes()).expect("events");
    let out = String::from_utf8(out.to_vec()).expect("text");
    assert_eq!(out, format!(": hi\n\nevent: message\ndata: {expected}\n\n"));
    assert!(stream.end().is_empty());
    let mut long = ToolList::new(tools, Kinds::Json);
    assert!(long.add(&vec![b' '; LARGEST_LIST + 1]).is_err());
  }
}
