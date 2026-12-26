//! Changes to one server in the text of a config. Comments and layout stay.

use serde::Deserialize;
use toml_edit::{DocumentMut, InlineTable, Item, Table, TableLike, Value};

/// What to change about a server. What isn't named stays.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Change {
  pub state: Option<String>,
  pub weight: Option<u32>,
  pub group: Option<u32>,
  pub connections: Option<u32>,
}

impl Change {
  fn write(&self, server: &mut dyn TableLike) {
    let numbers = [
      ("weight", self.weight),
      ("group", self.group),
      ("connections", self.connections),
    ];
    for (name, number) in numbers {
      if let Some(number) = number {
        server.insert(name, Item::Value(i64::from(number).into()));
      }
    }
    if let Some(state) = &self.state {
      server.insert("state", Item::Value(state.as_str().into()));
    }
  }
}

pub fn change_server(
  text: &str,
  pool: &str,
  address: &str,
  change: &Change,
) -> Result<String, String> {
  edit(text, pool, |servers| match servers {
    Servers::Array(array) => {
      let server = array
        .iter_mut()
        .find(|server| address_of(server).is_some_and(|other| same(other, address)))
        .ok_or_else(|| missing(pool, address))?;
      // The short form has no room for options.
      if let Some(written) = server.as_str().map(str::to_owned) {
        let decor = server.decor().clone();
        let mut table = InlineTable::new();
        table.insert("address", written.into());
        *server = Value::InlineTable(table);
        *server.decor_mut() = decor;
      }
      let table = server
        .as_inline_table_mut()
        .ok_or_else(|| missing(pool, address))?;
      change.write(table);
      table.fmt();
      Ok(())
    }
    Servers::Tables(tables) => {
      let table = tables
        .iter_mut()
        .find(|table| is_at(table, address))
        .ok_or_else(|| missing(pool, address))?;
      change.write(table);
      Ok(())
    }
  })
}

pub fn add_server(
  text: &str,
  pool: &str,
  address: &str,
  change: &Change,
) -> Result<String, String> {
  edit(text, pool, |servers| {
    match servers {
      Servers::Array(array) => {
        let mut table = InlineTable::new();
        table.insert("address", address.into());
        change.write(&mut table);
        array.push(table);
      }
      Servers::Tables(tables) => {
        let mut table = Table::new();
        table.insert("address", address.into());
        change.write(&mut table);
        tables.push(table);
      }
    }
    Ok(())
  })
}

pub fn remove_server(text: &str, pool: &str, address: &str) -> Result<String, String> {
  edit(text, pool, |servers| {
    let before = servers.len();
    match servers {
      Servers::Array(array) => {
        array.retain(|server| !address_of(server).is_some_and(|other| same(other, address)));
        if array.len() == before {
          return Err(missing(pool, address));
        }
      }
      Servers::Tables(tables) => {
        tables.retain(|table| !is_at(table, address));
        if tables.len() == before {
          return Err(missing(pool, address));
        }
      }
    }
    Ok(())
  })
}

/// Both ways to write the servers of a pool.
enum Servers<'a> {
  Array(&'a mut toml_edit::Array),
  Tables(&'a mut toml_edit::ArrayOfTables),
}

impl Servers<'_> {
  fn len(&self) -> usize {
    match self {
      Self::Array(array) => array.len(),
      Self::Tables(tables) => tables.len(),
    }
  }
}

fn edit(
  text: &str,
  pool: &str,
  change: impl FnOnce(Servers) -> Result<(), String>,
) -> Result<String, String> {
  let mut document: DocumentMut = text.parse().map_err(|error| format!("{error}"))?;
  let table = document
    .get_mut("pools")
    .and_then(Item::as_array_of_tables_mut)
    .and_then(|pools| {
      pools
        .iter_mut()
        .find(|table| table.get("name").and_then(Item::as_str) == Some(pool))
    })
    .ok_or_else(|| format!("there is no [[pools]] table named {pool}"))?;
  let servers = match table.get_mut("servers") {
    Some(Item::Value(Value::Array(array))) => Servers::Array(array),
    Some(Item::ArrayOfTables(tables)) => Servers::Tables(tables),
    _ => return Err(format!("pool {pool} has no list of servers")),
  };
  change(servers)?;
  Ok(document.to_string())
}

fn address_of(server: &Value) -> Option<&str> {
  server
    .as_str()
    .or_else(|| server.as_inline_table()?.get("address")?.as_str())
}

fn is_at(table: &Table, address: &str) -> bool {
  table
    .get("address")
    .and_then(Item::as_str)
    .is_some_and(|other| same(other, address))
}

/// Names of servers don't care about the case.
fn same(one: &str, other: &str) -> bool {
  one.eq_ignore_ascii_case(other)
}

fn missing(pool: &str, address: &str) -> String {
  format!("pool {pool} has no server {address}")
}

#[cfg(test)]
mod tests {
  use super::*;

  const TEXT: &str = r#"# Ours.
[[pools]]
name = "a"
servers = [
  "one:1", # the old one
  { address = "two:2", weight = 5 },
]

[[pools]]
name = "b"

[[pools.servers]]
address = "three:3"
"#;

  fn drain() -> Change {
    Change {
      state: Some("drain".to_owned()),
      ..Change::default()
    }
  }

  #[test]
  fn changes_a_server_in_each_form_and_nothing_else() {
    for (pool, address, before, after) in [
      (
        "a",
        "ONE:1",
        "\"one:1\"",
        "{ address = \"one:1\", state = \"drain\" }",
      ),
      (
        "a",
        "two:2",
        "weight = 5 }",
        "weight = 5, state = \"drain\" }",
      ),
      (
        "b",
        "three:3",
        "\"three:3\"\n",
        "\"three:3\"\nstate = \"drain\"\n",
      ),
    ] {
      let changed = change_server(TEXT, pool, address, &drain()).expect("a change");
      assert_eq!(changed, TEXT.replace(before, after));
    }
  }

  #[test]
  fn adds_and_removes_servers() {
    for pool in ["a", "b"] {
      let added = add_server(TEXT, pool, "new:4", &drain()).expect("a change");
      assert!(
        added.contains("new:4") && added.contains("drain"),
        "{added}"
      );
      let removed = remove_server(&added, pool, "new:4").expect("a change");
      assert!(!removed.contains("new:4"), "{removed}");
    }
  }

  #[test]
  fn says_what_is_not_there() {
    let error = |result: Result<String, String>| result.expect_err("an error");
    assert!(error(change_server(TEXT, "a", "x:1", &drain())).contains("no server x:1"));
    assert!(error(remove_server(TEXT, "b", "one:1")).contains("no server one:1"));
    assert!(error(add_server(TEXT, "c", "x:1", &drain())).contains("named c"));
  }
}
