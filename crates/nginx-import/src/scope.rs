//! What a place in the config inherits, and what its variables are in our words.

use std::collections::BTreeMap;

use crate::logic::{Logic, quote};
use crate::read::Directive;
use crate::words::plain_in_regex;

/// One place, such as a location: the blocks around it from the outside to the inside, and what is
/// known about variables there.
#[derive(Clone, Default)]
pub struct Scope<'a> {
  pub chain: Vec<&'a [Directive]>,
  /// Set by `set`.
  pub set: BTreeMap<String, Assigned>,
  /// Those with the same value for every request, such as `$document_root`.
  pub fixed: BTreeMap<&'static str, String>,
  pub brackets: Option<Brackets>,
  /// Whether all clients come to port 80 or 443, so that nobody writes the port behind the host.
  pub usual_port: bool,
  /// Whether it is the location that a server is by itself, for paths of no other one.
  pub is_server: bool,
}

/// What `$1` stands for.
#[derive(Clone)]
pub struct Brackets {
  pub names: Vec<String>,
  /// The regular expression of a location. A rule that uses it has to ask it again.
  pub test: Option<Logic>,
}

/// What `set` gave a variable.
#[derive(Clone)]
pub struct Assigned {
  pub first: String,
  /// Later values, and when they count. The last one wins.
  pub changes: Vec<(Logic, String)>,
}

impl<'a> Scope<'a> {
  /// The directives with one of these names on the innermost level that has any. The others don't
  /// count there.
  pub fn group(&self, names: &[&str]) -> Vec<&'a Directive> {
    for level in self.chain.iter().rev() {
      let has_name = |one: &&Directive| names.contains(&one.name.as_str());
      let found: Vec<&Directive> = level.iter().filter(has_name).collect();
      if !found.is_empty() {
        return found;
      }
    }
    Vec::new()
  }

  pub fn last(&self, name: &str) -> Option<&'a Directive> {
    self.group(&[name]).pop()
  }

  /// The `try_files` that counts here. It is the only one that inner blocks don't inherit.
  pub fn tries(&self) -> Option<&'a Directive> {
    match self.is_server {
      true => self.last("try_files"),
      false => self.own("try_files").last(),
    }
  }

  /// The same, but only what is written right here.
  pub fn own(&self, name: &str) -> impl Iterator<Item = &'a Directive> {
    let own = self.chain.last().copied().unwrap_or_default();
    own.iter().filter(move |one| one.name == name)
  }

  pub fn inside(&self, level: &'a [Directive]) -> Self {
    let mut inner = self.clone();
    inner.chain.push(level);
    inner
  }

  /// A rule can only use what brackets found when its condition has the regular expression.
  pub fn bind(&self, when: Logic, template: &str) -> Logic {
    let test = self
      .brackets
      .as_ref()
      .and_then(|brackets| brackets.test.clone());
    match test {
      Some(test) if uses_brackets(template) => when.and(test),
      _ => when,
    }
  }
}

pub fn uses_brackets(template: &str) -> bool {
  let mut after = template.split("${").skip(1);
  after.any(|rest| rest.starts_with(|letter: char| letter.is_ascii_digit()))
}

/// A piece of a text of NGINX.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Part {
  Text(String),
  Variable(String),
}

pub fn parts(text: &str) -> Vec<Part> {
  let mut all = Vec::new();
  let mut plain = String::new();
  let mut rest = text;
  while let Some((before, after)) = rest.split_once('$') {
    plain.push_str(before);
    let is_letter = |letter: char| letter.is_ascii_alphanumeric() || letter == '_';
    let (name, after) = if let Some(inner) = after.strip_prefix('{')
      && let Some((name, after)) = inner.split_once('}')
    {
      (name, after)
    } else if after.starts_with(|letter: char| letter.is_ascii_digit()) {
      after.split_at(1)
    } else {
      after.split_at(
        after
          .find(|letter| !is_letter(letter))
          .unwrap_or(after.len()),
      )
    };
    if name.is_empty() {
      plain.push('$');
    } else {
      if !plain.is_empty() {
        all.push(Part::Text(std::mem::take(&mut plain)));
      }
      all.push(Part::Variable(name.to_owned()));
    }
    rest = after;
  }
  plain.push_str(rest);
  if !plain.is_empty() {
    all.push(Part::Text(plain));
  }
  all
}

/// The names of all variables in a text.
pub fn variables(text: &str) -> Vec<String> {
  let names = parts(text).into_iter().filter_map(|part| match part {
    Part::Variable(name) => Some(name),
    Part::Text(_) => None,
  });
  names.collect()
}

/// A variable in our words.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Meaning {
  /// One value, which conditions can ask about too.
  Field(String),
  /// Text with values in it.
  Template(String),
}

impl Meaning {
  pub fn template(&self) -> String {
    match self {
      Self::Field(field) => format!("${{{field}}}"),
      Self::Template(text) => text.clone(),
    }
  }
}

/// Text without any values, where `$` has a meaning.
pub fn escape(text: &str) -> String {
  text.replace('$', "$$")
}

/// The variables that NGINX has by itself.
pub fn built_in(name: &str) -> Option<Meaning> {
  let field = match name {
    "uri" | "document_uri" | "fastcgi_script_name" => "path",
    "request_uri" => "sent_target",
    "args" | "query_string" => "query",
    "host" => "host",
    "http_host" => "header.host",
    "scheme" => "scheme",
    "request_method" => "method",
    "remote_addr" | "binary_remote_addr" => "client",
    "server_port" => "port",
    "status" | "upstream_status" => "status",
    "body_bytes_sent" | "bytes_sent" => "bytes_sent",
    "request_id" => "request_id",
    "remote_user" => "user",
    "time_iso8601" | "time_local" => "time.stamp",
    "msec" => "time.unix",
    "request_time" => "duration_ms",
    "upstream_response_time" | "upstream_header_time" => "server_ms",
    "upstream_addr" => "server",
    "upstream_cache_status" => "cache",
    "ssl_protocol" => "tls.version",
    "ssl_server_name" | "ssl_preread_server_name" => "tls.host",
    "ssl_client_s_dn" | "ssl_client_s_dn_legacy" => "tls.client_subject",
    "ssl_client_serial" => "tls.client_serial",
    "ssl_alpn_protocol" | "ssl_preread_alpn_protocols" => "tls.alpn",
    "server_protocol" => return Some(Meaning::Template("HTTP/${version}".to_owned())),
    "request" => {
      let line = "${method} ${sent_target} HTTP/${version}";
      return Some(Meaning::Template(line.to_owned()));
    }
    _ => {
      let dashes = |name: &str| name.replace('_', "-");
      let field = if let Some(header) = name.strip_prefix("http_") {
        format!("header.{}", dashes(header))
      } else if let Some(cookie) = name.strip_prefix("cookie_") {
        format!("cookie.{cookie}")
      } else if let Some(argument) = name.strip_prefix("arg_") {
        format!("query.{argument}")
      } else {
        let header = name
          .strip_prefix("sent_http_")
          .or(name.strip_prefix("upstream_http_"));
        format!("answer.{}", dashes(header?))
      };
      return Some(Meaning::Field(field));
    }
  };
  Some(Meaning::Field(field.to_owned()))
}

/// Whether a field has something that NGINX takes for yes: a text, but not `0`.
pub fn is_true(field: &str) -> Logic {
  let has = Logic::test(field);
  let can_be_zero = ["header.", "cookie.", "query.", "answer."];
  match can_be_zero.iter().any(|start| field.starts_with(start)) && field != "header.host" {
    true => has.and(Logic::Test(format!("{field} != '0'"))),
    false => has,
  }
}

/// Whether a field has exactly this value.
pub fn is_value(field: &str, value: &str) -> Logic {
  match (field, value) {
    (_, "") => Logic::test(field).not(),
    ("tls.version", version) => {
      let version = version.trim_start_matches("TLSv");
      let version = if version == "1" { "1.0" } else { version };
      Logic::Test(format!("{field} == {}", quote(version)))
    }
    // Right before the last quote, a `\\` would mean something else.
    _ if value.ends_with('\\') => is_text(field, value, ""),
    _ => Logic::Test(format!("{field} == {}", quote(value))),
  }
}

/// The same for a `map`, which doesn't tell large letters from small ones.
pub fn is_value_in_map(field: &str, value: &str) -> Logic {
  match value.contains(|letter: char| letter.is_ascii_alphabetic()) {
    true if field != "tls.version" => is_text(field, value, "(?i)"),
    _ => is_value(field, value),
  }
}

fn is_text(field: &str, value: &str, how: &str) -> Logic {
  let pattern = format!("{how}^{}$", plain_in_regex(value));
  Logic::Test(format!("{field} ~ {}", quote(&pattern)))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn variables_are_found_in_texts() {
    let text = |text: &str| Part::Text(text.to_owned());
    let variable = |name: &str| Part::Variable(name.to_owned());
    assert_eq!(
      parts("/a$1b${x}y$z-$"),
      [
        text("/a"),
        variable("1"),
        text("b"),
        variable("x"),
        text("y"),
        variable("z"),
        text("-$")
      ]
    );
    assert_eq!(variables("a$b$c"), ["b", "c"]);
  }

  #[test]
  fn all_built_in_variables_exist_in_our_language() {
    let names = "uri request_uri args host http_host scheme request_method remote_addr server_port \
      status body_bytes_sent request_id remote_user time_local request_time upstream_addr \
      upstream_response_time upstream_cache_status ssl_protocol ssl_server_name ssl_client_s_dn \
      ssl_client_serial ssl_alpn_protocol server_protocol request http_x_a cookie_a_b arg_x \
      sent_http_x_y upstream_http_z";
    for name in names.split_whitespace() {
      let meaning = built_in(name).expect(name).template();
      limentin_config::Template::parse(&meaning).expect(&meaning);
    }
    assert_eq!(built_in("nothing"), None);
  }

  #[test]
  fn the_innermost_level_with_a_name_counts() {
    use crate::folder::tests::Files;
    let text = "a 1; a 2; b 1; in { b 2; }";
    let files = Files::of(&[("/c", text)]);
    let all = crate::read::read(&files, std::path::Path::new("/c")).expect("a config");
    let outer = Scope {
      chain: vec![&all],
      ..Scope::default()
    };
    let inner = outer.inside(all.last().expect("a block").inner());
    let words = |name: &str| -> Vec<&str> {
      inner
        .group(&[name])
        .into_iter()
        .map(|one| one.word(0))
        .collect()
    };
    assert_eq!(words("a"), ["1", "2"]);
    assert_eq!(words("b"), ["2"]);
    assert_eq!(inner.own("a").count(), 0);
  }
}
