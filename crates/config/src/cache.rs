use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use http::HeaderName;
use limentin_base::Name;
use limentin_expression::{Moment, Template};

use crate::check::{Result, above_zero, check_name, wrong};
use crate::check_rule::{Names, header, known};
use crate::file::TextOr;
use crate::{file_rule as file, read_range};

const MEGABYTE: u64 = 1024 * 1024;

/// A place where answers are kept.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Cache {
  pub name: Name,
  /// In bytes.
  pub memory: u64,
  pub disk: Option<Disk>,
  /// The largest answer that it keeps, in bytes.
  pub largest: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Disk {
  pub folder: PathBuf,
  /// In bytes.
  pub most: u64,
}

/// How a rule uses a cache.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Caching {
  pub cache: Name,
  /// How long an answer is fresh whose server doesn't say it. The first range with its status wins.
  pub seconds: Vec<((u64, u64), Duration)>,
  /// Whether these times count more than what the server says.
  pub ignores_server: bool,
  /// What else tells answers apart.
  pub key: Vec<Template>,
  /// Parts of the query that change nothing. The server doesn't get them either. `utm_*` is every
  /// name that begins with `utm_`.
  pub without_query: Vec<String>,
  /// The server gets no cookies, so its answer can't depend on them.
  pub without_cookies: bool,
  /// Headers of a request that the server doesn't get, for the same reason.
  pub without_headers: Vec<HeaderName>,
  /// How long an old answer may still be used when the server fails, or while a new one comes.
  /// Without them, only what the server allows.
  pub stale_on_error: Option<Duration>,
  pub stale_while_refresh: Option<Duration>,
  /// Fetches large files in parts of this many bytes.
  pub parts: Option<u64>,
  /// Whether a client can ask for a new answer with `Cache-Control`.
  pub obeys_clients: bool,
  /// Where an answer names its tags.
  pub tags: HeaderName,
  /// Tells clients in `Cache-Status` where their answer comes from.
  pub tells: bool,
}

pub fn check_cache(cache: file::Cache) -> Result<Cache> {
  let name = check_name("cache", &cache.name)?;
  let what = format!("cache {name}");
  let bytes = |key: &str, megabytes: u32| {
    above_zero(&format!("{what}: {key}"), megabytes).map(|number| u64::from(number) * MEGABYTE)
  };
  let memory = bytes("memory_mb", cache.memory_mb)?;
  let largest = bytes("largest_mb", cache.largest_mb)?;
  if largest > memory {
    return wrong(format!(
      "{what}: largest_mb is more than memory_mb, but an answer is held in memory while it comes"
    ));
  }
  let disk = match cache.disk {
    None => None,
    Some(disk) if disk.folder.is_empty() => return wrong(format!("{what}: disk needs a folder")),
    Some(disk) => Some(Disk {
      folder: disk.folder.into(),
      most: bytes("disk: mb", disk.mb)?,
    }),
  };
  Ok(Cache {
    name,
    memory,
    disk,
    largest,
  })
}

/// A cache's name, or a table with more.
pub fn check_caching(
  names: &Names,
  place: &str,
  written: TextOr<file::Caching>,
) -> Result<Arc<Caching>> {
  let written = match written {
    TextOr::Text(cache) => file::Caching {
      cache,
      ..file::Caching::default()
    },
    TextOr::Table(table) => table,
  };
  let what = format!("{place}: cache");
  let cache = known(place, "cache", &written.cache, &names.caches)?;
  let time = |seconds: u32| Duration::from_secs(u64::from(seconds));
  let mut seconds = Vec::new();
  for (range, number) in &written.statuses {
    let Some(range) = read_range(range).filter(|(from, to)| *from >= 200 && *to < 600) else {
      return wrong(format!(
        "{what}: {range:?} is no status, write for example 404 or 500-599"
      ));
    };
    seconds.push((range, time(*number)));
  }
  // `404` counts more than `400-499`.
  seconds.sort_by_key(|((from, to), _)| to - from);
  if let Some(number) = written.seconds {
    for status in [200, 203, 301, 308] {
      seconds.push(((status, status), time(number)));
    }
  }
  if written.ignore_server && seconds.is_empty() {
    return wrong(format!("{what}: ignore_server needs seconds or statuses"));
  }
  let mut key = Vec::new();
  for text in written.key.map_or_else(Vec::new, |texts| texts.0) {
    let template = names.template(&what, &text)?;
    if template.moment() != Moment::Request {
      return wrong(format!(
        "{what}: {text:?} must be known when the request comes"
      ));
    }
    if template.uses_found() {
      return wrong(format!("{what}: {text:?} can't use what a condition found"));
    }
    key.push(template);
  }
  let is_name = |name: &String| {
    let name = name.strip_suffix('*').unwrap_or(name);
    !name.contains(['*', '=', '&'])
  };
  if let Some(name) = written.without_query.iter().find(|name| !is_name(name)) {
    return wrong(format!(
      "{what}: without_query {name:?} is no name such as fbclid or utm_*"
    ));
  }
  Ok(Arc::new(Caching {
    seconds,
    ignores_server: written.ignore_server,
    key,
    without_query: written.without_query,
    without_cookies: written.without_cookies,
    without_headers: written
      .without_headers
      .iter()
      .map(|name| header(place, name))
      .collect::<Result<_>>()?,
    stale_on_error: written.stale_on_error_seconds.map(time),
    stale_while_refresh: written.stale_while_refresh_seconds.map(time),
    parts: match written.parts_mb {
      None => None,
      Some(number) => {
        above_zero(&format!("{what}: parts_mb"), number)?;
        let bytes = u64::from(number) * MEGABYTE;
        if names
          .largest
          .get(&cache)
          .is_some_and(|largest| bytes > *largest)
        {
          return wrong(format!(
            "{what}: parts_mb is more than largest_mb of {cache}"
          ));
        }
        Some(bytes)
      }
    },
    obeys_clients: written.obey_clients,
    tags: header(place, written.tags_header.as_deref().unwrap_or("cache-tag"))?,
    tells: written.tell_clients,
    cache,
  }))
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;
  use std::time::Duration;

  use super::Caching;
  use crate::{Action, Config};

  fn caching(cache: &str, rule: &str) -> Result<Arc<Caching>, String> {
    let text = format!(
      "[[caches]]\nname = \"c\"\n{cache}\n[[pools]]\nname = \"p\"\nservers = [\"a:1\"]\n\
       [[virtual_servers]]\nname = \"a\"\nlisten = \"127.0.0.1:1\"\nrules = [{{ cache = {rule} }}]\n\
       routes = [{{ path = \"/\", pool = \"p\" }}]"
    );
    let config = Config::parse(&text).map_err(|error| error.to_string())?;
    let mut servers = config.virtual_servers.iter();
    let rule = servers.next().and_then(|server| server.rules.first());
    match rule.and_then(|rule| rule.actions.first()) {
      Some(Action::Cache(caching)) => Ok(Arc::clone(caching)),
      _ => Err("no cache".to_owned()),
    }
  }

  #[test]
  fn a_name_is_enough() {
    let short = caching("", "\"c\"").expect("a cache");
    assert_eq!(short, caching("", "{ in = \"c\" }").expect("a cache"));
    assert!(short.seconds.is_empty() && short.parts.is_none() && !short.obeys_clients);
  }

  #[test]
  fn the_narrower_range_of_statuses_comes_first() {
    let rule = "{ in = \"c\", seconds = 60, statuses = { 400-499 = 1, 404 = 5 } }";
    let seconds = &caching("", rule).expect("a cache").seconds;
    assert_eq!(seconds.first(), Some(&((404, 404), Duration::from_secs(5))));
    assert!(seconds.contains(&((200, 200), Duration::from_secs(60))));
  }

  #[test]
  fn refuses_what_makes_no_sense() {
    for (cache, rule, wanted) in [
      ("", "\"d\"", "no cache named d"),
      ("memory_mb = 0", "\"c\"", "memory_mb"),
      ("memory_mb = 1\nlargest_mb = 2", "\"c\"", "largest_mb"),
      ("disk = { folder = \"\", mb = 1 }", "\"c\"", "folder"),
      ("disk = { folder = \"/a\", mb = 0 }", "\"c\"", "mb"),
      ("", "{ in = \"c\", statuses = { 99 = 1 } }", "no status"),
      ("", "{ in = \"c\", ignore_server = true }", "needs seconds"),
      ("", "{ in = \"c\", key = \"${status}\" }", "must be known"),
      ("", "{ in = \"c\", without_query = [\"*a\"] }", "no name"),
      ("", "{ in = \"c\", key = \"${1}\" }", "found"),
      ("", "{ in = \"c\", parts_mb = 0 }", "parts_mb"),
      ("", "{ in = \"c\", parts_mb = 17 }", "parts_mb"),
      ("", "{ in = \"c\", tags_header = \"a b\" }", "a b"),
    ] {
      let error = caching(cache, rule).expect_err(rule);
      assert!(error.contains(wanted), "{cache} {rule}: {error}");
    }
  }
}
