#![cfg(test)]

mod tests {
  use std::time::Duration;

  use limentin_config::{Action, Config, PluginKind};

  fn config(plugin: &str, rule: &str) -> Result<Config, String> {
    let text = format!(
      r#"
      plugin_signers = ["me.pem"]
      [[plugins]]
      name = "p"
      {plugin}
      [[pools]]
      name = "users"
      servers = [{{ address = "127.0.0.1:1" }}]
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:18473"
      routes = [{{ path = "/", pool = "users" }}]
      rules = [{{ {rule} }}]
      "#
    );
    Config::parse(&text).map_err(|error| error.to_string())
  }

  #[test]
  fn a_plugin_is_a_file_or_a_service() {
    let config = config(
      "file = \"p.wasm\"\npools = [\"users\"]\ncpu_ms = 5\nfacts = { who = \"${client}\" }\n\
       settings = { a = [1, \"x\"] }",
      "plugin = \"p\"",
    );
    let config = config.expect("a config");
    let plugin = config.plugins.first().expect("a plugin");
    assert_eq!(plugin.settings, r#"{"a":[1,"x"]}"#);
    let PluginKind::File(file) = &plugin.kind else {
      panic!("not a file");
    };
    assert_eq!(file.cpu, Duration::from_millis(5));
    assert_eq!(file.signers.len(), 1);
    let rule = config
      .virtual_servers
      .first()
      .and_then(|one| one.rules.first());
    let actions = &rule.expect("a rule").actions;
    assert!(matches!(actions.as_slice(), [Action::Plugin(name)] if name.as_str() == "p"));
  }

  #[test]
  fn says_what_is_wrong() {
    let good = "file = \"p.wasm\"";
    let service = "service = { pool = \"users\", path = \"/\", steps = [\"answer\"] }";
    assert!(config(service, "plugin = \"p\"").is_ok());
    for (plugin, rule, wanted) in [
      ("", "plugin = \"p\"", "either file or service"),
      (good, "plugin = \"q\"", "no plugin named q"),
      (
        "file = \"p\"\npools = [\"x\"]",
        "plugin = \"p\"",
        "no pool named x",
      ),
      (
        "file = \"p\"\nmemory_mb = 5000",
        "plugin = \"p\"",
        "memory_mb",
      ),
      ("file = \"p\"\ncpu_ms = 0", "plugin = \"p\"", "above 0"),
      (
        "file = \"p\"\non_failure = \"x\"",
        "plugin = \"p\"",
        "refuse or pass",
      ),
      (
        "file = \"p\"\nfacts = { a = \"${finished}\" }",
        "plugin = \"p\"",
        "nobody knows",
      ),
      (
        &format!("{service}\ncpu_ms = 5"),
        "plugin = \"p\"",
        "a service only knows",
      ),
      (
        "service = { pool = \"users\", path = \"/\", steps = [\"x\"] }",
        "plugin = \"p\"",
        "steps are",
      ),
    ] {
      let error = config(plugin, rule).expect_err(plugin);
      assert!(error.contains(wanted), "{plugin}: {error}");
    }
  }
}
