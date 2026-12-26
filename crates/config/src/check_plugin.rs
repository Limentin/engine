use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use limentin_expression::{Moment, Template};

use crate::check::{Result, above_zero, check_name, count, wrong};
use crate::check_rule::{Names, known};
use crate::{Plugin, PluginFile, PluginKind, PluginService, file_rule as file};

/// WebAssembly can't have more.
const MOST_MEMORY: u32 = 4095;
const MEGABYTE: usize = 1024 * 1024;

pub fn check_plugin(plugin: file::Plugin, signers: &[PathBuf], names: &Names) -> Result<Plugin> {
  let name = check_name("plugin", &plugin.name)?;
  let what = format!("plugin {name}");
  let kind = match (plugin.file, plugin.service) {
    (Some(file), None) => PluginKind::File(PluginFile {
      file: file.into(),
      signers: signers.to_vec(),
      files: check_files(plugin.files),
      pools: plugin
        .pools
        .iter()
        .map(|pool| known(&what, "pool", pool, &names.pools))
        .collect::<Result<_>>()?,
      cpu: milliseconds(&what, "cpu_ms", plugin.cpu_ms.unwrap_or(100))?,
      memory: match plugin.memory_mb.unwrap_or(64) {
        most @ 1..=MOST_MEMORY => count("memory_mb", most)? * MEGABYTE,
        _ => return wrong(format!("{what}: memory_mb is from 1 to {MOST_MEMORY}")),
      },
      instances: count(
        &format!("{what}: instances"),
        plugin.instances.unwrap_or(1000),
      )?,
      requests_per_instance: above_zero(
        &format!("{what}: requests_per_instance"),
        plugin.requests_per_instance.unwrap_or(10_000),
      )?,
      table_entries: count(
        &format!("{what}: table_entries"),
        plugin.table_entries.unwrap_or(10_000),
      )?,
    }),
    (None, Some(service)) => {
      let for_files = [
        plugin.cpu_ms,
        plugin.memory_mb,
        plugin.instances,
        plugin.requests_per_instance,
        plugin.table_entries,
      ];
      if for_files.iter().any(Option::is_some)
        || !plugin.files.is_empty()
        || !plugin.pools.is_empty()
      {
        return wrong(format!(
          "{what}: a service only knows settings, facts, on_failure and wait_ms"
        ));
      }
      PluginKind::Service(check_service(&what, service, names)?)
    }
    _ => return wrong(format!("{what}: it needs either file or service")),
  };
  let mut facts = Vec::new();
  for (fact, text) in plugin.facts {
    let template: Template = names.template(&format!("{what}: fact {fact}"), &text)?;
    if template.moment() == Moment::End || template.moment() == Moment::Body {
      return wrong(format!(
        "{what}: fact {fact} is something that nobody knows when the plugin runs"
      ));
    }
    if template.uses_found() {
      return wrong(format!(
        "{what}: fact {fact} can't use what a condition found"
      ));
    }
    facts.push((fact, template));
  }
  Ok(Plugin {
    kind,
    settings: match serde_json::to_string(&plugin.settings) {
      Ok(settings) => settings,
      Err(error) => return wrong(format!("{what}: settings: {error}")),
    },
    facts,
    pass_on_failure: match plugin.on_failure.as_deref() {
      None | Some("refuse") => false,
      Some("pass") => true,
      Some(other) => {
        return wrong(format!(
          "{what}: on_failure is refuse or pass, not {other:?}"
        ));
      }
    },
    wait: milliseconds(&what, "wait_ms", plugin.wait_ms.unwrap_or(30_000))?,
    name,
  })
}

fn check_files(files: BTreeMap<String, String>) -> Vec<(String, PathBuf)> {
  let files = files.into_iter();
  files.map(|(name, file)| (name, file.into())).collect()
}

fn milliseconds(what: &str, name: &str, value: u32) -> Result<Duration> {
  let value = above_zero(&format!("{what}: {name}"), value)?;
  Ok(Duration::from_millis(u64::from(value)))
}

fn check_service(what: &str, service: file::Service, names: &Names) -> Result<PluginService> {
  if !service.path.starts_with('/') {
    return wrong(format!("{what}: the path must start with a slash"));
  }
  let (mut on_request, mut on_answer) = (false, false);
  for step in &service.steps {
    match step.as_str() {
      "request" => on_request = true,
      "answer" => on_answer = true,
      other => {
        return wrong(format!(
          "{what}: steps are request and answer, not {other:?}"
        ));
      }
    }
  }
  if !on_request && !on_answer {
    return wrong(format!("{what}: it needs steps, request or answer"));
  }
  Ok(PluginService {
    pool: known(what, "pool", &service.pool, &names.pools)?,
    path: service.path,
    on_request,
    on_answer,
    body: usize::try_from(service.body_bytes).unwrap_or(usize::MAX),
  })
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use crate::{Action, Config, PluginKind};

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
