//! One part of the text of a config, for tools that take care of some parts and leave the others
//! alone. Comments and layout stay wherever nothing changes.

use serde_json::{Map, Number, Value as Json};
use toml_edit::{
  Array, ArrayOfTables, Decor, DocumentMut, InlineTable, Item, Table, TableLike, Value,
};

/// Longer ones are written over several lines.
const WIDTH: usize = 90;

const LISTENERS: &str = "listeners";
const UDP: &str = "udp:";

/// A setting at the top, such as `limits`, or one entry of a list there, such as the pool `web`.
/// The name of a listener is its address, with `udp:` in front if it is one for UDP.
#[derive(Clone, Copy, Debug)]
pub struct Part<'a> {
  pub setting: &'a str,
  pub name: Option<&'a str>,
}

impl Part<'_> {
  /// How the entries of its list say their name.
  fn key(self) -> &'static str {
    match self.setting {
      LISTENERS => "address",
      _ => "name",
    }
  }

  fn is(self, entry: &dyn TableLike) -> bool {
    let text = |key| entry.get(key).and_then(Item::as_str);
    let Some(name) = self.name else {
      return false;
    };
    let is_udp = self.setting == LISTENERS && text("protocol") == Some("udp");
    let name = match is_udp {
      true => name.strip_prefix(UDP),
      false => Some(name),
    };
    name.is_some() && text(self.key()) == name
  }

  /// The same entry with its name in it, which comes first.
  fn with_name(self, mut entry: Map<String, Json>) -> Result<Map<String, Json>, String> {
    let name = self.name.unwrap_or_default();
    let udp = name.strip_prefix(UDP);
    let (name, is_udp) = match udp.filter(|_| self.setting == LISTENERS) {
      Some(address) => (address, true),
      None => (name, false),
    };
    let mut named = Map::new();
    named.insert(self.key().to_owned(), name.into());
    if self.setting == LISTENERS {
      let protocol = if is_udp { "udp" } else { "tcp" };
      let is_said = is_udp || entry.contains_key("protocol");
      named.extend(is_said.then(|| ("protocol".to_owned(), protocol.into())));
    }
    for (key, value) in &named {
      if let Some(other) = entry.remove(key).filter(|other| other != value) {
        return Err(format!(
          "{key} is {value} in the path and {other} in the body"
        ));
      }
    }
    named.extend(entry);
    Ok(named)
  }

  pub fn title(self) -> String {
    match self.name {
      Some(name) => format!("{} {name}", self.setting),
      None => self.setting.to_owned(),
    }
  }

  fn missing(self) -> String {
    format!("the config has no {}", self.title())
  }
}

/// The whole config, for programs that don't read TOML.
pub fn read_all(text: &str) -> Result<Json, String> {
  Ok(table_to_json(parse(text)?.as_table()))
}

/// The part as it is written, or `None` if there is no such part.
pub fn read(text: &str, part: Part<'_>) -> Result<Option<Json>, String> {
  let document = parse(text)?;
  let there = document.get(part.setting);
  let entry = match (part.name, there) {
    (_, None) => return Ok(None),
    (None, Some(whole)) => return Ok(to_json(whole)),
    (Some(_), Some(Item::ArrayOfTables(tables))) => {
      let entry = tables.iter().find(|table| part.is(*table));
      entry.map(|table| table_to_json(table))
    }
    (Some(_), Some(Item::Value(Value::Array(array)))) => {
      let mut entries = array.iter().filter_map(Value::as_inline_table);
      entries
        .find(|table| part.is(*table))
        .map(|table| table_to_json(table))
    }
    (Some(_), Some(_)) => None,
  };
  Ok(entry)
}

/// Puts the part there, instead of the one that may be there already.
pub fn write(text: &str, part: Part<'_>, new: Json) -> Result<String, String> {
  let mut document = parse(text)?;
  if part.name.is_none() {
    // At the top, everything has a headline of its own.
    match (document.contains_key(part.setting), new) {
      (false, Json::Object(new)) => {
        document.insert(part.setting, Item::Table(as_table(new)?));
      }
      (false, Json::Array(new)) if is_tables(&new) => {
        document.insert(part.setting, as_tables(new)?);
      }
      (_, new) => change(document.as_table_mut(), part.setting, new)?,
    }
    return Ok(document.to_string());
  }
  let Json::Object(new) = new else {
    return Err(format!("{} is an object", part.title()));
  };
  let new = part.with_name(new)?;
  let list = document.entry(part.setting);
  let list = list.or_insert_with(|| Item::ArrayOfTables(ArrayOfTables::new()));
  match list {
    Item::ArrayOfTables(tables) => {
      let there = tables.iter_mut().find(|table| part.is(*table));
      match there {
        Some(table) => merge(table, new)?,
        None => tables.push(as_table(new)?),
      }
    }
    Item::Value(Value::Array(array)) => {
      let there = array.iter_mut().find(|value| is_named_value(value, part));
      match there {
        Some(value) => put(value, Json::Object(new))?,
        None => array.push(as_value(Json::Object(new))?),
      }
    }
    _ => return Err(format!("{} is no list with names", part.setting)),
  }
  Ok(document.to_string())
}

pub fn remove(text: &str, part: Part<'_>) -> Result<String, String> {
  let mut document = parse(text)?;
  let is_done = match (part.name, document.get_mut(part.setting)) {
    (_, None) => false,
    (None, Some(_)) => document.remove(part.setting).is_some(),
    (Some(_), Some(Item::ArrayOfTables(tables))) => {
      let before = tables.len();
      tables.retain(|table| !part.is(table));
      tables.len() < before
    }
    (Some(_), Some(Item::Value(Value::Array(array)))) => {
      let before = array.len();
      array.retain(|value| !is_named_value(value, part));
      array.len() < before
    }
    (Some(_), Some(_)) => false,
  };
  match is_done {
    true => Ok(document.to_string()),
    false => Err(part.missing()),
  }
}

fn parse(text: &str) -> Result<DocumentMut, String> {
  text.parse().map_err(|error| format!("{error}"))
}

fn is_named_value(value: &Value, part: Part<'_>) -> bool {
  let table = value.as_inline_table();
  table.is_some_and(|table| part.is(table))
}

// ---------------------------------------------------------------------------------- what is there

fn to_json(item: &Item) -> Option<Json> {
  match item {
    Item::None => None,
    Item::Value(value) => Some(value_to_json(value)),
    Item::Table(table) => Some(table_to_json(table)),
    Item::ArrayOfTables(tables) => {
      let all = tables.iter().map(|table| table_to_json(table));
      Some(Json::Array(all.collect()))
    }
  }
}

fn table_to_json(table: &dyn TableLike) -> Json {
  let all = table
    .iter()
    .filter_map(|(key, item)| Some((key.to_owned(), to_json(item)?)));
  Json::Object(all.collect())
}

fn value_to_json(value: &Value) -> Json {
  match value {
    Value::String(text) => text.value().as_str().into(),
    Value::Integer(number) => (*number.value()).into(),
    Value::Float(number) => Number::from_f64(*number.value()).map_or(Json::Null, Json::Number),
    Value::Boolean(is_on) => (*is_on.value()).into(),
    // No option is a date.
    Value::Datetime(date) => date.value().to_string().into(),
    Value::Array(array) => array.iter().map(value_to_json).collect(),
    Value::InlineTable(table) => table_to_json(table),
  }
}

/// JSON doesn't tell 5 from 5.0.
fn is_same(one: &Json, other: &Json) -> bool {
  match (one, other) {
    (Json::Number(one), Json::Number(other)) => one == other || one.as_f64() == other.as_f64(),
    (Json::Array(one), Json::Array(other)) => {
      one.len() == other.len()
        && one
          .iter()
          .zip(other)
          .all(|(one, other)| is_same(one, other))
    }
    (Json::Object(one), Json::Object(other)) => {
      let is_there = |(key, value): (&String, &Json)| {
        let other = other.get(key);
        other.is_some_and(|other| is_same(value, other))
      };
      one.len() == other.len() && one.iter().all(is_there)
    }
    _ => one == other,
  }
}

// ------------------------------------------------------------------------------------ what is new

/// Changes a table until it says the same as `new`.
fn merge(table: &mut Table, new: Map<String, Json>) -> Result<(), String> {
  let gone: Vec<String> = table
    .iter()
    .map(|(key, _)| key.to_owned())
    .filter(|key| new.get(key).is_none_or(Json::is_null))
    .collect();
  for key in gone {
    table.remove(&key);
  }
  for (key, value) in new {
    change(table, &key, value)?;
  }
  Ok(())
}

fn change(table: &mut Table, key: &str, new: Json) -> Result<(), String> {
  if new.is_null() {
    table.remove(key);
    return Ok(());
  }
  let there = table.get_mut(key);
  if there
    .as_deref()
    .and_then(to_json)
    .is_some_and(|there| is_same(&there, &new))
  {
    return Ok(());
  }
  match (there, new) {
    (Some(Item::Table(there)), Json::Object(new)) => merge(there, new),
    (Some(Item::ArrayOfTables(there)), Json::Array(new)) if is_tables(&new) => {
      *there = merge_all(there, new)?;
      Ok(())
    }
    (Some(Item::Value(there)), new) => put(there, new),
    (_, new) => {
      table.insert(key, as_item(new)?);
      Ok(())
    }
  }
}

/// What tells entries of a list apart that have no name.
const TELLING: [&str; 5] = ["name", "address", "path", "matches", "when"];

/// Entries that were there already stay as they are written, also when they move.
fn merge_all(there: &ArrayOfTables, new: Vec<Json>) -> Result<ArrayOfTables, String> {
  let mut old: Vec<(Json, Table)> = there
    .iter()
    .map(|table| (table_to_json(table), table.clone()))
    .collect();
  let mut all = ArrayOfTables::new();
  for entry in new {
    let place = place_of(&old, &entry);
    let Json::Object(entry) = entry else {
      return Err("a list has objects and other things in it".to_owned());
    };
    all.push(match place {
      Some(place) => {
        let (_, mut table) = old.remove(place);
        merge(&mut table, entry)?;
        // Where it stands now is the order of the list.
        table.set_position(None);
        table
      }
      None => as_table(entry)?,
    });
  }
  Ok(all)
}

/// Which of the old entries this one was before.
fn place_of<T>(old: &[(Json, T)], entry: &Json) -> Option<usize> {
  let same = old.iter().position(|(there, _)| is_same(there, entry));
  same.or_else(|| {
    let key = TELLING.iter().find(|key| entry.get(key).is_some())?;
    old
      .iter()
      .position(|(there, _)| there.get(key) == entry.get(key))
  })
}

/// Changes only what is different. The space and the comments around it stay.
fn put(there: &mut Value, new: Json) -> Result<(), String> {
  match (there, new) {
    (Value::InlineTable(there), Json::Object(new)) => {
      let names: Vec<String> = there.iter().map(|(key, _)| key.to_owned()).collect();
      there.retain(|key, _| new.get(key).is_some_and(|value| !value.is_null()));
      for (key, value) in new.into_iter().filter(|(_, value)| !value.is_null()) {
        match there.get_mut(&key) {
          Some(old) if is_same(&value_to_json(old), &value) => {}
          Some(old) => put(old, value)?,
          None => {
            there.insert(&key, as_value(value)?);
          }
        }
      }
      if !there.iter().map(|(key, _)| key).eq(names.iter()) {
        there.fmt();
      }
      Ok(())
    }
    (Value::Array(there), Json::Array(new)) if !there.is_empty() => put_all(there, new),
    (there, new) => {
      let around = there.decor().clone();
      *there = as_value(new)?;
      *there.decor_mut() = around;
      Ok(())
    }
  }
}

/// The same for a list. What is new stands like what was at its place, or at the end.
fn put_all(there: &mut Array, new: Vec<Json>) -> Result<(), String> {
  let spaces: Vec<Decor> = there.iter().map(|value| value.decor().clone()).collect();
  let mut old: Vec<(Json, (usize, Value))> = there
    .iter()
    .enumerate()
    .map(|(index, value)| (value_to_json(value), (index, value.clone())))
    .collect();
  there.clear();
  for (index, entry) in new.into_iter().enumerate() {
    let was = place_of(&old, &entry).map(|place| old.remove(place).1);
    let (was_at, mut value) = match was {
      Some((was_at, mut value)) => {
        put(&mut value, entry)?;
        (Some(was_at), value)
      }
      None => (None, as_value(entry)?),
    };
    // On one line, the first stands directly behind the bracket and the others behind a space.
    let stays = was_at.is_some_and(|was_at| (was_at == 0) == (index == 0));
    let has_line = was_at.is_some() && own_line(value.decor()).is_some();
    if !stays && !has_line {
      let usual = if index == 0 { "" } else { " " };
      let line = spaces.get(index).or(spaces.last()).and_then(own_line);
      *value.decor_mut() = Decor::new(line.unwrap_or_else(|| usual.to_owned()), "");
    }
    there.push_formatted(value);
  }
  Ok(())
}

/// How far a value is from the left, if it has a line of its own.
fn own_line(decor: &Decor) -> Option<String> {
  let before = decor.prefix()?.as_str()?;
  let (_, space) = before.rsplit_once('\n')?;
  Some(format!("\n{space}"))
}

fn is_tables(list: &[Json]) -> bool {
  !list.is_empty() && list.iter().all(Json::is_object)
}

fn as_table(new: Map<String, Json>) -> Result<Table, String> {
  let mut table = Table::new();
  for (key, value) in new {
    if !value.is_null() {
      table.insert(&key, as_item(value)?);
    }
  }
  Ok(table)
}

fn as_tables(new: Vec<Json>) -> Result<Item, String> {
  let tables: Result<ArrayOfTables, String> = new
    .into_iter()
    .filter_map(|entry| match entry {
      Json::Object(entry) => Some(as_table(entry)),
      _ => None,
    })
    .collect();
  tables.map(Item::ArrayOfTables)
}

/// On one line if there is room, and otherwise as tables with a headline of their own.
fn as_item(new: Json) -> Result<Item, String> {
  let short = as_value(new.clone())?;
  let is_long = |value: &Value| value.to_string().chars().count() > WIDTH;
  let is_long = match &short {
    Value::InlineTable(_) => is_long(&short),
    Value::Array(all) => all
      .iter()
      .any(|value| value.is_inline_table() && is_long(value)),
    _ => false,
  };
  match new {
    Json::Object(new) if is_long => as_table(new).map(Item::Table),
    Json::Array(new) if is_long && is_tables(&new) => as_tables(new),
    _ => Ok(Item::Value(short)),
  }
}

fn as_value(new: Json) -> Result<Value, String> {
  Ok(match new {
    Json::Null => return Err("null can only stand for an option that is left out".to_owned()),
    Json::Bool(is_on) => is_on.into(),
    Json::String(text) => text.into(),
    Json::Number(number) => match (number.as_i64(), number.as_f64()) {
      (Some(whole), _) => whole.into(),
      (None, Some(other)) if !number.is_u64() => other.into(),
      _ => return Err(format!("{number} is too large")),
    },
    Json::Array(new) => {
      let all: Result<Vec<Value>, String> = new.into_iter().map(as_value).collect();
      let mut array: Array = all?.into_iter().collect();
      if array.to_string().chars().count() > WIDTH {
        for value in array.iter_mut() {
          value.decor_mut().set_prefix("\n  ");
        }
        array.set_trailing("\n");
        array.set_trailing_comma(true);
      }
      Value::Array(array)
    }
    Json::Object(new) => {
      let mut table = InlineTable::new();
      for (key, value) in new {
        if !value.is_null() {
          table.insert(&key, as_value(value)?);
        }
      }
      Value::InlineTable(table)
    }
  })
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  use super::*;

  const TEXT: &str = r#"# Ours.
trusted_proxies = ["10.0.0.0/8"] # the one in front

[limits]
connections = 5000 # enough

# Everybody comes in here.
[[virtual_servers]]
name = "shop"
listen = "0.0.0.0:80"

# The rest.
[[virtual_servers.routes]]
path = "/"
pool = "web"

# Pictures.
[[virtual_servers.routes]]
path = "/img"
pool = "files"

[[listeners]]
address = "0.0.0.0:443"

# The shop itself.
[[pools]]
name = "web"
servers = ["one:1", "two:2"] # in the cellar
balance = "random" # why not

# Every second.
[pools.health]
path = "/health" # says "good"
interval_seconds = 1

[[pools]]
name = "files"
servers = ["three:3"]
"#;

  fn one<'a>(setting: &'a str, name: &'a str) -> Part<'a> {
    Part {
      setting,
      name: Some(name),
    }
  }

  fn all(setting: &str) -> Part<'_> {
    Part {
      setting,
      name: None,
    }
  }

  fn web() -> Json {
    read(TEXT, one("pools", "web"))
      .expect("a config")
      .expect("a pool")
  }

  #[test]
  fn reads_an_entry_by_its_name_and_a_setting_as_a_whole() {
    let there = json!({
      "name": "web",
      "servers": ["one:1", "two:2"],
      "balance": "random",
      "health": { "path": "/health", "interval_seconds": 1 },
    });
    assert_eq!(web(), there);
    for (part, there) in [
      (all("limits"), Some(json!({ "connections": 5000 }))),
      (all("trusted_proxies"), Some(json!(["10.0.0.0/8"]))),
      (
        one("listeners", "0.0.0.0:443"),
        Some(json!({ "address": "0.0.0.0:443" })),
      ),
      (one("pools", "other"), None),
      (one("limits", "connections"), None),
      (all("cluster"), None),
    ] {
      assert_eq!(read(TEXT, part).expect("a config"), there, "{part:?}");
    }
  }

  #[test]
  fn writing_what_is_there_changes_nothing() {
    assert_eq!(write(TEXT, one("pools", "web"), web()), Ok(TEXT.to_owned()));
    for setting in ["limits", "trusted_proxies", "virtual_servers", "pools"] {
      let there = read(TEXT, all(setting)).expect("a config").expect("this");
      assert_eq!(write(TEXT, all(setting), there), Ok(TEXT.to_owned()));
    }
  }

  #[test]
  fn changes_only_what_is_different() {
    let mut pool = web();
    pool["servers"] = json!(["one:1"]);
    pool["health"]["interval_seconds"] = json!(5);
    pool["balance"] = Json::Null;
    let changed = write(TEXT, one("pools", "web"), pool).expect("a change");
    let wanted = TEXT
      .replace("[\"one:1\", \"two:2\"]", "[\"one:1\"]")
      .replace("balance = \"random\" # why not\n", "")
      .replace("interval_seconds = 1", "interval_seconds = 5");
    assert_eq!(changed, wanted);
  }

  #[test]
  fn adds_an_entry_at_the_end_of_its_list() {
    let pool = json!({ "servers": ["four:4"], "health": { "path": "/" }, "tls": null });
    let changed = write(TEXT, one("pools", "new"), pool).expect("a change");
    let added = "\n[[pools]]\nname = \"new\"\nservers = [\"four:4\"]\nhealth = { path = \"/\" }\n";
    assert_eq!(changed, format!("{TEXT}{added}"));
    let first = write("", one("pools", "new"), json!({})).expect("a change");
    assert_eq!(first.trim(), "[[pools]]\nname = \"new\"");
  }

  #[test]
  fn a_new_setting_at_the_top_gets_a_headline() {
    for (setting, new, wanted) in [
      (
        "limits",
        json!({ "connections": 5 }),
        "\n[limits]\nconnections = 5\n",
      ),
      (
        "sites",
        json!([{ "name": "a" }]),
        "\n[[sites]]\nname = \"a\"\n",
      ),
    ] {
      let text = "# Ours.\n[[pools]]\nname = \"web\"\n";
      let changed = write(text, all(setting), new).expect("a change");
      assert_eq!(changed, format!("{text}{wanted}"));
    }
    let trusted = write("[limits]\n", all("trusted_proxies"), json!(["10.0.0.1"]));
    assert_eq!(
      trusted,
      Ok("trusted_proxies = [\"10.0.0.1\"]\n[limits]\n".to_owned())
    );
  }

  #[test]
  fn a_long_part_gets_headlines_and_can_be_read_again() {
    let long = "a".repeat(60);
    let server = json!({
      "name": "big",
      "listen": ["0.0.0.0:1"],
      "routes": [
        { "path": "/a", "rules": [{ "when": long, "rewrite": long }, { "last": true }] },
        { "path": "/b", "pool": "web" },
      ],
      "compression": { "types": [long, long] },
      "hosts": [long, long],
    });
    let part = one("virtual_servers", "big");
    let changed = write(TEXT, part, server.clone()).expect("a change");
    for headline in [
      "[[virtual_servers.routes]]",
      "[[virtual_servers.routes.rules]]",
      "[virtual_servers.compression]",
    ] {
      let count = |text: &str| text.matches(headline).count();
      assert!(count(&changed) > count(TEXT), "{changed}");
    }
    assert!(changed.lines().all(|line| line.chars().count() < 100));
    assert_eq!(read(&changed, part).expect("a config"), Some(server));
  }

  #[test]
  fn entries_of_a_list_keep_their_comments_when_they_move() {
    let part = one("virtual_servers", "shop");
    let mut server = read(TEXT, part).expect("a config").expect("a server");
    server["routes"] = json!([
      { "path": "/img", "pool": "web" },
      { "path": "/new", "pool": "web" },
      { "path": "/", "pool": "web" },
    ]);
    let changed = write(TEXT, part, server.clone()).expect("a change");
    assert_eq!(read(&changed, part).expect("a config"), Some(server));
    let places = ["# Pictures.\n[[", "\"/img\"", "\"/new\"", "# The rest.\n[["];
    let places: Vec<Option<usize>> = places.iter().map(|text| changed.find(text)).collect();
    assert!(places.iter().all(Option::is_some), "{changed}");
    assert!(places.is_sorted(), "{changed}");
  }

  #[test]
  fn entries_in_short_form_work_too() {
    let text = "pools = [{ name = \"a\", servers = [] }, { name = \"b\", servers = [] }]\n";
    let changed = write(text, one("pools", "b"), json!({ "servers": ["x:1"] })).expect("a change");
    assert_eq!(
      changed,
      text
        .replace("\"b\", servers = []", "\"b\"")
        .replace("{ name = \"b\" }", "{ name = \"b\", servers = [\"x:1\"] }")
    );
    let removed = remove(text, one("pools", "b")).expect("a change");
    assert_eq!(removed, "pools = [{ name = \"a\", servers = [] }]\n");
  }

  #[test]
  fn an_address_can_have_options_for_tcp_and_for_udp() {
    let udp = one("listeners", "udp:0.0.0.0:443");
    let options = json!({ "receive_buffer": 5 });
    let changed = write(TEXT, udp, options).expect("a change");
    let added =
      "\n[[listeners]]\naddress = \"0.0.0.0:443\"\nprotocol = \"udp\"\nreceive_buffer = 5\n";
    assert!(changed.contains(added), "{changed}");
    let tcp = one("listeners", "0.0.0.0:443");
    let options = json!({ "protocol": "tcp", "backlog": 9 });
    let changed = write(&changed, tcp, options).expect("a change");
    assert!(changed.contains(added), "{changed}");
    let there = read(&changed, tcp).expect("a config").expect("options");
    assert_eq!(there["backlog"], 9);
    let removed = remove(&changed, udp).expect("a change");
    assert_eq!(read(&removed, udp), Ok(None));
    assert_eq!(read(&removed, tcp), Ok(Some(there)));
    assert!(write(TEXT, tcp, json!({ "protocol": "udp" })).is_err());
  }

  #[test]
  fn removes_an_entry_or_a_setting() {
    let removed = remove(TEXT, one("pools", "web")).expect("a change");
    assert_eq!(read(&removed, one("pools", "web")), Ok(None));
    assert!(removed.contains("\"files\"") && !removed.contains("/health"));
    let removed = remove(TEXT, all("limits")).expect("a change");
    assert_eq!(
      removed,
      TEXT.replace("[limits]\nconnections = 5000 # enough\n\n", "")
    );
    for part in [one("pools", "other"), all("cluster"), one("limits", "a")] {
      assert!(remove(TEXT, part).is_err(), "{part:?}");
    }
  }

  #[test]
  fn refuses_what_is_no_part() {
    let long = u64::MAX;
    for (part, new, reason) in [
      (one("pools", "a"), json!([]), "is an object"),
      (one("pools", "a"), json!({ "name": "b" }), "in the path and"),
      (one("limits", "a"), json!({}), "no list"),
      (all("limits"), json!({ "connections": long }), "too large"),
      (all("trusted_proxies"), json!([null]), "left out"),
    ] {
      let refused = write(TEXT, part, new);
      let error = refused.expect_err("no change");
      assert!(error.contains(reason), "{error}");
    }
  }

  #[test]
  fn a_small_change_leaves_the_rest_of_a_line_as_it_is() {
    let text = r#"[[pools]]
name = "a"
servers = ["a:1", { address = "b:1", weight = 2 }] # two
health = { path = "/", rise = 2 }
hosts = [
  "one", # the first
  "two",
]
"#;
    let pool = one("pools", "a");
    let change = |new: Json| write(text, pool, new).expect("a change");
    let servers = json!(["a:1", { "weight": 3, "address": "b:1" }, "c:1"]);
    let hosts = json!(["one", "two", "three"]);
    let more = change(json!({
      "servers": servers, "health": { "fall": 1, "path": "/up", "rise": 2 }, "hosts": hosts,
    }));
    assert_eq!(
      more,
      text
        .replace("weight = 2 }]", "weight = 3 }, \"c:1\"]")
        .replace("\"/\", rise = 2", "\"/up\", rise = 2, fall = 1")
        .replace("  \"two\",\n", "  \"two\",\n  \"three\",\n")
    );
    let less = change(json!({
      "servers": [{ "address": "b:1" }], "health": { "path": "/" }, "hosts": ["one"],
    }));
    assert!(
      less.contains("servers = [{ address = \"b:1\" }] # two"),
      "{less}"
    );
    assert!(less.contains("health = { path = \"/\" }"), "{less}");
    assert_eq!(
      read(&less, pool).expect("a config").expect("a pool")["hosts"],
      json!(["one"])
    );
  }
}
