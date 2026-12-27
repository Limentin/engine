#![cfg(test)]

mod tests {
  use std::sync::Arc;

  use limentin_config::{Config, Files};

  fn files(text: &str) -> Result<Arc<Files>, String> {
    let text = format!(
      "[[virtual_servers]]\nname = \"a\"\nlisten = \"127.0.0.1:1\"\n\
       routes = [{{ path = \"/\", files = {text} }}]"
    );
    let config = Config::parse(&text).map_err(|error| error.to_string())?;
    let mut servers = config.virtual_servers.into_iter();
    let route = servers
      .next()
      .and_then(|server| server.routes.into_iter().next());
    Ok(route.and_then(|route| route.files).expect("files"))
  }

  #[test]
  fn a_folder_is_enough() {
    let short = files("\"/srv\"").expect("files");
    assert_eq!(short, files("{ folder = \"/srv\" }").expect("files"));
    assert_eq!(short.index, ["index.html"]);
    assert_eq!(short.charset.as_deref(), Some("utf-8"));
    assert!(!short.listing && !short.hidden && short.packed.is_empty());
  }

  #[test]
  fn refuses_what_leads_out_of_the_folder_or_makes_no_sense() {
    for (text, wanted) in [
      ("\"\"", "needs a folder"),
      ("{ folder = \"/a\", index = \"../b\" }", "index"),
      ("{ folder = \"/a\", index = \"\" }", "index"),
      ("{ folder = \"/a\", fallback = \"b\" }", "fallback"),
      ("{ folder = \"/a\", fallback = \"/../b\" }", "fallback"),
      ("{ folder = \"/a\", packed = [\"zip\"] }", "packed"),
      ("{ folder = \"/a\", types = { a = \"b\" } }", "not a type"),
      ("{ folder = \"/a\", charset = \"a b\" }", "charset"),
    ] {
      let error = files(text).expect_err(text);
      assert!(error.contains(wanted), "{text}: {error}");
    }
  }
}
