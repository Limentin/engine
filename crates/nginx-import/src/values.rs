//! `map`, `geo` and `split_clients`: variables whose value depends on something else.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::import::{Cases, Import};
use crate::logic::{Logic, quote};
use crate::out::{Entries, Section, Value, entry, table};
use crate::read::Directive;
use crate::scope::{Meaning, Scope, is_value_in_map, variables};
use crate::words::regex;

/// Where a variable gets its value from.
pub struct Source<'a> {
  pub block: &'a Directive,
  /// The variable that is looked up, as NGINX writes it.
  by: &'a str,
  kind: Kind,
  default: &'a str,
  lines: Vec<Line<'a>>,
  /// The field that says it, once a table is made.
  field: Option<String>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Kind {
  Map,
  Geo,
  Split,
}

#[derive(Clone)]
struct Line<'a> {
  key: Key,
  value: &'a str,
  from: &'a Directive,
}

#[derive(Clone)]
enum Key {
  Text(String),
  Pattern(String),
  /// The hosts below a name, with their dot.
  Below(String),
  Networks(Vec<String>),
}

impl<'a> Import<'a> {
  /// Reads all blocks of one level that set variables.
  pub fn find_sources(&mut self, level: &'a [Directive]) {
    for block in level {
      let name = match block.name.as_str() {
        "map" | "split_clients" => block.word(1),
        "geo" if block.words.len() > 1 => block.word(1),
        "geo" => block.word(0),
        _ => continue,
      };
      let source = match block.name.as_str() {
        "map" => self.read_map(block),
        "geo" => self.read_geo(block),
        _ => self.read_split(block),
      };
      self.sources.insert(name.trim_start_matches('$'), source);
    }
  }

  fn read_map(&mut self, block: &'a Directive) -> Source<'a> {
    let has_hosts = block.inner().iter().any(|line| line.name == "hostnames");
    let mut source = Source {
      block,
      by: block.word(0),
      kind: Kind::Map,
      default: "",
      lines: Vec::new(),
      field: None,
    };
    for line in block.inner() {
      let name = line.name.as_str();
      let value = line.word(0);
      let key = match name {
        "default" => {
          source.default = value;
          continue;
        }
        "hostnames" | "volatile" | "include" if line.words.len() < 2 => continue,
        _ if name.starts_with('~') => {
          let (text, ignore_case) = match name.strip_prefix("~*") {
            Some(text) => (text, true),
            None => (name.trim_start_matches('~'), false),
          };
          match regex(text, ignore_case) {
            Ok((pattern, _)) => Key::Pattern(pattern),
            Err(why) => {
              self.notes.missing(line, &why);
              continue;
            }
          }
        }
        _ if has_hosts && (name.starts_with("*.") || name.starts_with('.')) => {
          let end = name.trim_start_matches('*');
          if name.starts_with('.') {
            source.lines.push(Line {
              key: Key::Text(end.trim_start_matches('.').to_owned()),
              value,
              from: line,
            });
          }
          Key::Below(end.to_owned())
        }
        // `\default` is the text, not the word.
        _ => Key::Text(name.strip_prefix('\\').unwrap_or(name).to_owned()),
      };
      source.lines.push(Line {
        key,
        value,
        from: line,
      });
    }
    source
  }

  fn read_geo(&mut self, block: &'a Directive) -> Source<'a> {
    let mut source = Source {
      block,
      by: if block.words.len() > 1 {
        block.word(0)
      } else {
        "$remote_addr"
      },
      kind: Kind::Geo,
      default: "",
      lines: Vec::new(),
      field: None,
    };
    for line in block.inner() {
      let value = line.word(0);
      let networks = match line.name.as_str() {
        "default" => {
          source.default = value;
          continue;
        }
        "ranges" | "include" => continue,
        "proxy" | "proxy_recursive" | "delete" => {
          self.notes.missing(
            line,
            "write trusted proxies as trusted_proxies, and leave out networks",
          );
          continue;
        }
        name => networks_of(name),
      };
      if networks.is_empty() {
        self.notes.missing(line, "it is no network");
        continue;
      }
      source.lines.push(Line {
        key: Key::Networks(networks),
        value,
        from: line,
      });
    }
    source
  }

  fn read_split(&mut self, block: &'a Directive) -> Source<'a> {
    let lines = block.inner().iter().map(|line| Line {
      key: Key::Text(line.name.clone()),
      value: line.word(0),
      from: line,
    });
    Source {
      block,
      by: block.word(0),
      kind: Kind::Split,
      default: "",
      lines: lines.collect(),
      field: None,
    }
  }

  /// Whether some values of a variable have variables in them again.
  pub fn has_variable_values(&self, name: &str, scope: &Scope<'a>) -> bool {
    let is_variable = |text: &str| !variables(text).is_empty();
    !scope.set.contains_key(name)
      && self.sources.get(name).is_some_and(|source| {
        is_variable(source.default) || source.lines.iter().any(|line| is_variable(line.value))
      })
  }

  /// All values that a map or a split can give, without variables in them.
  pub fn source_values(&self, name: &str) -> Vec<&'a str> {
    let source = self.sources.get(name);
    let values = source.into_iter().flat_map(|source| {
      let default = (source.kind != Kind::Split).then_some(source.default);
      default
        .into_iter()
        .chain(source.lines.iter().map(|line| line.value))
    });
    let mut all: Vec<&str> = Vec::new();
    for value in values {
      if !all.contains(&value) {
        all.push(value);
      }
    }
    all
  }

  /// The values of a map as cases. Later ones count more.
  ///
  /// # Errors
  /// When what it looks up can't stand in a condition.
  pub fn source_cases(&mut self, name: &str, scope: &Scope<'a>) -> Result<Cases, String> {
    let source = self.sources.get(name).ok_or("there is no such variable")?;
    let (block, by, default) = (source.block, source.by, source.default);
    if source.kind != Kind::Map {
      return Err(format!("${name} has variables in its values"));
    }
    let lines = source.lines.clone();
    self.notes.done(block);
    self.notes.done_all(block.inner());
    let [variable] = variables(by)
      .try_into()
      .map_err(|_| "it looks up more than one value")?;
    let field = match self.meaning(&variable, scope)? {
      Meaning::Field(field) => field,
      Meaning::Template(_) => return Err(format!("a condition can't ask about ${variable} here")),
    };
    let mut cases = vec![(Logic::Always, default.to_owned())];
    // A text counts more than a pattern, and the first pattern more than the next.
    let rank = |line: &Line| match line.key {
      Key::Pattern(_) => 0,
      Key::Below(_) => 1,
      Key::Text(_) | Key::Networks(_) => 2,
    };
    let mut lines: Vec<Line> = lines.into_iter().rev().collect();
    lines.sort_by_key(rank);
    for line in lines {
      let test = match &line.key {
        Key::Text(text) => is_value_in_map(&field, text),
        Key::Pattern(pattern) => Logic::Test(format!("{field} ~ {}", quote(pattern))),
        Key::Below(end) => Logic::Test(format!("{field} ends_with {}", quote(end))),
        Key::Networks(all) => Logic::one_of(&field, all),
      };
      cases.push((test, line.value.to_owned()));
    }
    Ok(cases)
  }

  /// The field for a variable of a map, whose table is made now if it isn't there yet.
  ///
  /// # Errors
  /// When a table can't do what it does.
  pub fn source_field(&mut self, name: &str, scope: &Scope<'a>) -> Result<String, String> {
    let source = self.sources.get(name).ok_or("there is no such variable")?;
    if let Some(field) = &source.field {
      return Ok(field.clone());
    }
    let (block, by, kind) = (source.block, source.by, source.kind);
    let (default, lines) = (source.default, source.lines.clone());
    let global = Scope {
      chain: scope.chain.first().copied().into_iter().collect(),
      ..Scope::default()
    };
    if self.has_variable_values(name, scope) {
      return Err(format!("${name} has variables in its values"));
    }
    for other in variables(by) {
      if self.sources.contains_key(other.as_str()) {
        return Err(format!(
          "${name} looks up another variable of a map or a split"
        ));
      }
    }
    let by = self.template(by, &global)?;
    let table_name = self.names.new_name("table", name);
    let mut entries: Entries = vec![entry("name", table_name.as_str()), entry("by", by)];
    if kind == Kind::Split {
      entries.push(entry("parts", split_parts(&lines)?));
      self.notes.different(
        block,
        "the shares are the same, but other clients get into each of them",
      );
    } else {
      self.add_lines(kind, default, &lines, &mut entries);
      self.notes.done(block);
    }
    let read = block.inner().iter().filter(|line| {
      let is_word =
        ["default", "hostnames", "volatile", "ranges", "include"].contains(&&*line.name);
      is_word || lines.iter().any(|one| one.from.id == line.id)
    });
    self.notes.done_all(read);
    let (head, field) = match kind {
      Kind::Split => ("[[splits]]", format!("split.{table_name}")),
      _ => ("[[tables]]", format!("table.{table_name}")),
    };
    let section = Section::new(head, format!("{} {}", block.place, block.show()), entries);
    self.tables.push(section);
    if let Some(source) = self.sources.get_mut(name) {
      source.field = Some(field.clone());
    }
    Ok(field)
  }

  fn add_lines(&self, kind: Kind, default: &str, lines: &[Line<'a>], entries: &mut Entries) {
    let (mut texts, mut patterns): (Entries, Vec<Value>) = Default::default();
    for line in lines {
      match &line.key {
        // The first of several counts.
        Key::Text(text) if !texts.iter().any(|(key, _)| key == text) => {
          texts.push(entry(text, line.value));
        }
        Key::Text(_) => {}
        Key::Networks(all) => {
          // The last of several counts.
          for network in all {
            texts.retain(|(key, _)| key != network);
            texts.push(entry(network, line.value));
          }
        }
        Key::Pattern(pattern) => patterns.push(table(vec![
          entry("matches", pattern.as_str()),
          entry("value", line.value),
        ])),
        Key::Below(end) => patterns.push(table(vec![
          entry(
            "matches",
            format!("(?i){}$", crate::words::plain_in_regex(end)),
          ),
          entry("value", line.value),
        ])),
      }
    }
    if kind == Kind::Geo {
      entries.push(entry("kind", "network"));
    } else if texts
      .iter()
      .any(|(key, _)| key.contains(|c: char| c.is_ascii_alphabetic()))
    {
      entries.push(entry("ignore_case", true));
    }
    if !texts.is_empty() {
      entries.push(entry("entries", table(texts)));
    }
    if !patterns.is_empty() {
      entries.push(entry("patterns", patterns));
    }
    if !default.is_empty() {
      entries.push(entry("default", default));
    }
  }
}

fn split_parts(lines: &[Line]) -> Result<Vec<Value>, String> {
  let mut left: u32 = 10_000;
  let mut parts = Vec::new();
  for line in lines {
    let Key::Text(share) = &line.key else {
      continue;
    };
    let hundredths = if share == "*" {
      left
    } else {
      let wrong = || format!("{share} is no share");
      let percent: f64 = share.trim_end_matches('%').parse().map_err(|_| wrong())?;
      let hundredths = format!("{:.0}", percent * 100.0);
      hundredths
        .parse()
        .ok()
        .filter(|part| *part <= left)
        .ok_or_else(wrong)?
    };
    left -= hundredths;
    parts.push((line.value, hundredths));
  }
  if left > 0 {
    // NGINX gives nothing to the rest.
    parts.push(("", left));
  }
  let part = |(value, hundredths): (&str, u32)| {
    table(vec![
      entry("value", value),
      entry("percent", Value::Decimal(f64::from(hundredths) / 100.0)),
    ])
  };
  Ok(parts.into_iter().map(part).collect())
}

/// A network, an address or a range of addresses, as networks.
pub fn networks_of(text: &str) -> Vec<String> {
  if limentin_config::Network::parse(text).is_some() {
    return vec![text.to_owned()];
  }
  if let Some(network) = without_rest(text) {
    return vec![network];
  }
  let address = |text: &str| text.trim().parse::<Ipv4Addr>().ok().map(u32::from);
  let Some((from, to)) = text.split_once('-') else {
    return Vec::new();
  };
  let (Some(from), Some(to)) = (address(from), address(to)) else {
    return Vec::new();
  };
  let mut networks = Vec::new();
  let (mut at, end) = (u64::from(from), u64::from(to) + 1);
  while at < end {
    // The largest one that begins here and doesn't go too far.
    let mut length = 32;
    while length > 0 {
      let wider = 1_u64 << (33 - length);
      if at % wider != 0 || at + wider > end {
        break;
      }
      length -= 1;
    }
    let start = Ipv4Addr::from(u32::try_from(at).unwrap_or(u32::MAX));
    networks.push(format!("{start}/{length}"));
    at += 1_u64 << (32 - length);
  }
  networks
}

/// `10.1.2.3/8` as `10.0.0.0/8`, which is what NGINX takes it for.
fn without_rest(text: &str) -> Option<String> {
  let (address, length) = text.split_once('/')?;
  let length: u32 = length.parse().ok()?;
  let start: IpAddr = match address.parse().ok()? {
    IpAddr::V4(address) => {
      let mask = u32::MAX
        .checked_shl(32_u32.checked_sub(length)?)
        .unwrap_or(0);
      Ipv4Addr::from(u32::from(address) & mask).into()
    }
    IpAddr::V6(address) => {
      let mask = u128::MAX
        .checked_shl(128_u32.checked_sub(length)?)
        .unwrap_or(0);
      Ipv6Addr::from(u128::from(address) & mask).into()
    }
  };
  Some(format!("{start}/{length}"))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::testing::http;

  #[test]
  fn ranges_become_networks() {
    assert_eq!(networks_of("10.0.0.0/8"), ["10.0.0.0/8"]);
    assert_eq!(networks_of("10.1.2.3/8"), ["10.0.0.0/8"]);
    assert_eq!(networks_of("2001:db8::1/32"), ["2001:db8::/32"]);
    assert_eq!(networks_of("10.0.0.0-10.0.0.255"), ["10.0.0.0/24"]);
    assert_eq!(
      networks_of("10.0.0.1-10.0.0.6"),
      ["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"]
    );
    assert_eq!(networks_of("0.0.0.0-255.255.255.255"), ["0.0.0.0/0"]);
    assert!(networks_of("nothing").is_empty() && networks_of("10.0.0.9-10.0.0.1").is_empty());
  }

  #[test]
  fn maps_become_tables() {
    http(
      "map $http_host $name { hostnames; default ''; a.test a; *.b.test b; ~^c c; }
       geo $inside { default 0; 10.0.0.0/8 1; 192.168.0.0-192.168.0.255 1; }
       split_clients $remote_addr $part { 10% new; * ''; }
       server {
         location /a { return 200 $name$part; }
         location /b { if ($inside) { return 200 in; } if ($inside = 0) { return 200 out; } }
       }",
    )
    .has(
      r#"name = "name"
         by = "${header.host}"
         ignore_case = true
         entries = { "a.test" = "a" }
         patterns = [{ matches = '(?i)\.b\.test$', value = "b" }, { matches = "^c", value = "c" }]"#,
    )
    .has("kind = \"network\"\nentries = { \"10.0.0.0/8\" = \"1\", \"192.168.0.0/24\" = \"1\" }\ndefault = \"0\"")
    .has("parts = [{ value = \"new\", percent = 10.0 }, { value = \"\", percent = 90.0 }]")
    .has("{ when = \"table.inside && table.inside != '0'\", answer = { status = 200, text = \"in\"")
    .has("{ when = \"table.inside == '0'\", answer = { status = 200, text = \"out\"")
    .says("other clients get into each of them");
  }

  #[test]
  fn a_map_that_gives_variables_becomes_conditions() {
    http(
      "map $http_x_proto $proto { default $scheme; https https; }
       map $proto $deep { default a; https b; }
       server {
         location /a { proxy_set_header X-P $proto; proxy_pass http://127.0.0.1:81; }
         location /b { return 200 $deep; }
       }",
    )
    .has("X-P = \"${scheme}\" } } },\n{ when = \"header.x-proto ~ '(?i)^https$'\", headers = { set = { X-P = \"https\" } } },")
    .says("$deep looks up another variable of a map or a split");
  }

  #[test]
  fn a_map_does_not_tell_large_letters_from_small_ones() {
    http(
      "map $http_x_key $to { default $http_a; Secret $http_b; 12 $http_c; }
       server { location / { return 200 $to; } }",
    )
    .has("{ when = \"header.x-key ~ '(?i)^Secret$'\"");
  }

  #[test]
  fn a_backslash_at_the_end_is_no_quote() {
    http("server { location / { if ($http_x = 'a\\\\') { return 403; } return 200; } }")
      .has(r#"when = "header.x ~ '^a\\\\$'""#);
  }
}
