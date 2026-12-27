//! The description of the config file as a JSON Schema. Editors complete and check with it, the
//! reference of the documentation is made from it, and so are the forms of the console.

use std::borrow::Cow;

use schemars::generate::SchemaSettings;
use schemars::transform::{Transform, transform_subschemas};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde_json::Value;

use crate::{File, OneOrMany, TextOr};

/// Everything that a config file can have in it, with a description of each option.
#[must_use]
pub fn schema() -> Value {
  // Many editors for TOML know this version only.
  let settings = SchemaSettings::draft07().with_transform(AsInToml);
  settings
    .into_generator()
    .into_root_schema_for::<File>()
    .into()
}

/// TOML has no `null`: what isn't there is left out. And nobody has to know our kinds of numbers.
#[derive(Clone)]
struct AsInToml;

impl Transform for AsInToml {
  fn transform(&mut self, schema: &mut Schema) {
    transform_subschemas(self, schema);
    if let Some(Value::Array(kinds)) = schema.get_mut("type") {
      kinds.retain(|kind| kind != "null");
      if let [only] = kinds.as_slice() {
        let only = only.clone();
        schema.insert("type".to_owned(), only);
      }
    }
    if let Some(Value::Array(choices)) = schema.get_mut("anyOf") {
      choices.retain(|choice| choice.get("type").is_none_or(|kind| kind != "null"));
      if let [only] = choices.as_slice() {
        let only = only.clone();
        schema.remove("anyOf");
        match only {
          Value::Object(only) if !only.contains_key("$ref") => schema.ensure_object().extend(only),
          // This version overlooks everything that stands next to a reference.
          only => {
            schema.insert("allOf".to_owned(), Value::Array(vec![only]));
          }
        }
      }
    }
    if schema.get("default").is_some_and(Value::is_null) {
      schema.remove("default");
    }
    schema.remove("format");
  }
}

impl JsonSchema for OneOrMany {
  fn inline_schema() -> bool {
    true
  }

  fn schema_name() -> Cow<'static, str> {
    "OneOrMany".into()
  }

  fn json_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
      "anyOf": [
        { "type": "string" },
        { "type": "array", "items": { "type": "string" } },
      ]
    })
  }
}

impl<T: JsonSchema> JsonSchema for TextOr<T> {
  fn inline_schema() -> bool {
    true
  }

  fn schema_name() -> Cow<'static, str> {
    format!("TextOr{}", T::schema_name()).into()
  }

  fn json_schema(generator: &mut SchemaGenerator) -> Schema {
    json_schema!({ "anyOf": [{ "type": "string" }, generator.subschema_for::<T>()] })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn at<'a>(schema: &'a Value, path: &str) -> &'a Value {
    schema.pointer(path).expect("the schema has this")
  }

  /// Every place in the schema that describes an option.
  fn options(schema: &Value, place: &str, found: &mut Vec<(String, Value)>) {
    let parts = schema.get("definitions").and_then(Value::as_object);
    for (name, part) in parts.into_iter().flatten() {
      options(part, name, found);
    }
    let properties = schema.get("properties").and_then(Value::as_object);
    for (name, option) in properties.into_iter().flatten() {
      found.push((format!("{place}.{name}"), option.clone()));
    }
  }

  #[test]
  fn every_option_has_a_description() {
    let mut found = Vec::new();
    options(&schema(), "", &mut found);
    assert!(found.len() > 400, "only {} options", found.len());
    let without: Vec<&String> = found
      .iter()
      .filter(|(_, option)| option.get("description").is_none())
      .map(|(name, _)| name)
      .collect();
    assert!(without.is_empty(), "{without:?}");
  }

  #[test]
  fn an_option_says_its_kind_its_words_and_what_it_is_without_it() {
    let schema = schema();
    let balance = at(&schema, "/definitions/Pool/properties/balance");
    assert_eq!(at(balance, "/type"), "string");
    assert_eq!(at(balance, "/default"), "round-robin");
    assert_eq!(at(balance, "/enum/4"), "hash");
    let queue = at(&schema, "/definitions/Pool/properties/queue");
    assert_eq!(at(queue, "/allOf/0/$ref"), "#/definitions/Queue");
  }

  #[test]
  fn an_option_with_two_ways_to_write_it_has_both() {
    let schema = schema();
    let listen = at(&schema, "/definitions/VirtualServer/properties/listen");
    assert_eq!(at(listen, "/anyOf/0/type"), "string");
    assert_eq!(at(listen, "/anyOf/1/type"), "array");
    let server = at(&schema, "/definitions/Pool/properties/servers/items");
    assert_eq!(at(server, "/anyOf/1/$ref"), "#/definitions/Server");
    let files = at(&schema, "/definitions/Route/properties/files");
    assert_eq!(at(files, "/anyOf/1/$ref"), "#/definitions/FilesTable");
  }

  #[test]
  fn nothing_in_it_is_null_or_depends_on_this_computer() {
    let text = schema().to_string();
    assert!(!text.contains("null"), "{text}");
    let folder = std::env::temp_dir();
    let folder = format!("{:?}", folder.display().to_string());
    assert!(!text.contains(&folder), "{folder}");
  }
}
