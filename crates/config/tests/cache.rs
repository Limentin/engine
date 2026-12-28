#![cfg(test)]

mod tests {
  use std::sync::Arc;
  use std::time::Duration;

  use limentin_config::Caching;
  use limentin_config::{Action, Config};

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
  fn a_small_cache_only_keeps_small_answers() {
    let largest = |megabytes: u32| {
      let text = format!(
        "admin = {{ socket = \"s\" }}\ncaches = [{{ name = \"c\", memory_mb = {megabytes} }}]"
      );
      let config = Config::parse(&text).expect("a config");
      config
        .caches
        .first()
        .map(|cache| cache.largest / (1024 * 1024))
    };
    assert_eq!(largest(2), Some(2));
    assert_eq!(largest(200), Some(16));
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
      (
        "disk = { folder = \"/a\", mb = 1, answers = 0 }",
        "\"c\"",
        "answers",
      ),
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
