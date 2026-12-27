//! `limentin new`: configs for common setups, to begin with. Each template is a config with
//! comments, and its first lines say what it is for and which values it needs.

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::io::{Error, ErrorKind};
use std::os::unix::fs::{MetadataExt, chown};
use std::path::Path;

/// What a package puts in the place of the config. Nobody misses it.
const OF_THE_PACKAGE: &str = include_str!("../../../packaging/limentin.toml");

/// Where the template `first` puts its socket, because everybody may write there. An installed gateway
/// has a better place, and can't see this one.
const SOCKET_TO_TRY: &str = "/tmp/limentin.sock";
const SOCKET_OF_THE_PACKAGE: &str = "/run/limentin/admin.sock";

/// Homebrew keeps the files of services below a folder of its own.
const HOMEBREW: Option<&str> = if !cfg!(target_os = "macos") {
  None
} else if cfg!(target_arch = "aarch64") {
  Some("/opt/homebrew")
} else {
  Some("/usr/local")
};

/// In the order in which the list shows them.
const TEMPLATES: [(&str, &str); 10] = [
  ("first", include_str!("../templates/first.toml")),
  ("site", include_str!("../templates/site.toml")),
  ("files", include_str!("../templates/files.toml")),
  ("php", include_str!("../templates/php.toml")),
  ("api", include_str!("../templates/api.toml")),
  ("sign-in", include_str!("../templates/sign-in.toml")),
  ("tcp", include_str!("../templates/tcp.toml")),
  ("models", include_str!("../templates/models.toml")),
  ("way-out", include_str!("../templates/way-out.toml")),
  ("console", include_str!("../templates/console.toml")),
];

struct Template {
  about: &'static str,
  values: Vec<Wanted>,
  config: String,
}

/// A value that somebody has to say.
struct Wanted {
  name: &'static str,
  /// Whether there can be several.
  is_list: bool,
  /// What it is when nobody says it.
  usual: Option<&'static str>,
  about: &'static str,
}

impl Template {
  fn find(name: &str) -> Option<Self> {
    let (_, text) = TEMPLATES.iter().find(|(other, _)| *other == name)?;
    let mut heads = text.lines().map_while(|line| line.strip_prefix("#: "));
    let about = heads.next()?;
    let values = heads.filter_map(Wanted::read).collect();
    let rest = text.lines().skip_while(|line| line.starts_with("#:"));
    let config: Vec<&str> = rest.collect();
    Some(Self {
      about,
      values,
      config: config.join("\n").trim_start().to_owned() + "\n",
    })
  }
}

impl Wanted {
  /// Reads `name: about`, `name...: about` or `name = usual: about`.
  fn read(line: &'static str) -> Option<Self> {
    let (head, about) = line.split_once(": ")?;
    let (name, usual) = match head.split_once(" = ") {
      Some((name, usual)) => (name, Some(usual)),
      None => (head, None),
    };
    Some(Self {
      name: name.trim_end_matches("..."),
      is_list: name.ends_with("..."),
      usual,
      about,
    })
  }
}

/// All templates with their values.
#[must_use]
pub fn list() -> String {
  let mut text = "limentin new <template> <new config.toml> [<name>=<value>]...\n".to_owned();
  for (name, _) in TEMPLATES {
    if let Some(template) = Template::find(name) {
      let _ = write!(text, "\n{}", describe(name, &template));
    }
  }
  text.trim_end().to_owned()
}

fn describe(name: &str, template: &Template) -> String {
  let mut text = format!("{name}\n  {}\n", template.about);
  for value in &template.values {
    let example = match (value.is_list, value.usual) {
      (true, _) => format!("{0}=… [{0}=…]", value.name),
      (false, Some(usual)) => format!("[{}={usual}]", value.name),
      (false, None) => format!("{}=…", value.name),
    };
    let _ = writeln!(text, "    {example}  {}", value.about);
  }
  text
}

/// Writes a new config, and says what to do next.
///
/// # Errors
/// When there is no such template, when a value is missing or can't be used, or when there is a
/// config already.
pub fn write_new(name: &str, file: &str, words: &[&str]) -> Result<String, String> {
  let of_the_package = with_folders_below(HOMEBREW, OF_THE_PACKAGE);
  let is_installed = std::fs::read_to_string(file).is_ok_and(|text| text == of_the_package);
  let mut config = fill(name, words)?;
  if is_installed {
    config = config.replace(SOCKET_TO_TRY, SOCKET_OF_THE_PACKAGE);
  }
  let config = with_folders_below(HOMEBREW, &config);
  let (written, next) = if is_installed {
    // Not a new file, so that it still belongs to the user of the gateway.
    (std::fs::write(file, config), "limentin reload".to_owned())
  } else {
    let there = OpenOptions::new().write(true).create_new(true).open(file);
    let written = there.and_then(|mut file| file.write_all(config.as_bytes()));
    if written.is_ok() {
      give_to_the_owner_of_the_folder(Path::new(file));
    }
    (written, format!("limentin run {file}"))
  };
  written.map_err(|error| format!("{file}: {}", why(&error)))?;
  Ok(format!(
    "{file} is written. Have a look at it, and then: {next}"
  ))
}

/// Root writes the config, but it is the user of the gateway who saves changes into it.
fn give_to_the_owner_of_the_folder(file: &Path) {
  let folder = file
    .parent()
    .filter(|folder| !folder.as_os_str().is_empty());
  if let Ok(folder) = std::fs::metadata(folder.unwrap_or(Path::new("."))) {
    // Only root may, and nobody else needs it.
    let _ = chown(file, Some(folder.uid()), Some(folder.gid()));
  }
}

fn why(error: &Error) -> String {
  match error.kind() {
    ErrorKind::AlreadyExists => "there is a config already, and it stays as it is".to_owned(),
    _ => error.to_string(),
  }
}

fn with_folders_below(prefix: Option<&str>, config: &str) -> String {
  let Some(prefix) = prefix else {
    return config.to_owned();
  };
  config
    .replace("/etc/limentin", &format!("{prefix}/etc/limentin"))
    .replace("/run/limentin", &format!("{prefix}/var/run/limentin"))
    .replace("/var/lib/limentin", &format!("{prefix}/var/lib/limentin"))
    .replace("/var/log/limentin", &format!("{prefix}/var/log/limentin"))
    .replace("/usr/share/limentin", &format!("{prefix}/share/limentin"))
}

fn fill(name: &str, words: &[&str]) -> Result<String, String> {
  let template = Template::find(name)
    .ok_or_else(|| format!("there is no template {name:?}. `limentin new` lists them"))?;
  let wrong = |what: String| format!("{what}\n\n{}", describe(name, &template));
  let mut said = Vec::new();
  for word in words {
    let (name, value) = word
      .split_once('=')
      .ok_or_else(|| wrong(format!("{word:?} isn't written as name=value")))?;
    if template.values.iter().all(|wanted| wanted.name != name) {
      return Err(wrong(format!("nobody asked for {name:?}")));
    }
    // Inside of a text of TOML, these would mean something. `$` would, inside of the config.
    if value.is_empty() || value.contains(['"', '\\', '$', '<', '>', '\n']) {
      return Err(wrong(format!("{name} can't be {value:?}")));
    }
    said.push((name, value));
  }
  let mut config = template.config.clone();
  for wanted in &template.values {
    let mut values: Vec<&str> = said
      .iter()
      .filter(|(name, _)| *name == wanted.name)
      .map(|(_, value)| *value)
      .collect();
    if values.is_empty() {
      values.extend(wanted.usual);
    }
    let name = wanted.name;
    config = match (values.as_slice(), wanted.is_list) {
      ([], _) => return Err(wrong(format!("{name} is missing"))),
      (all, true) => config.replace(&format!("<{name}...>"), &all.join("\", \"")),
      ([only], false) => config.replace(&format!("<{name}>"), only),
      (_, false) => return Err(wrong(format!("{name} is there twice"))),
    };
  }
  Ok(config)
}

#[cfg(test)]
mod tests {
  use limentin_config::Config;

  use super::*;

  fn words(name: &str) -> &'static [&'static str] {
    match name {
      "first" => &["to=127.0.0.1:3000"],
      "tcp" => &[
        "listen=0.0.0.0:5432",
        "to=10.0.0.1:5432",
        "to=10.0.0.2:5432",
      ],
      "models" => &["to=10.0.0.11:8000", "model=qwen3-32b"],
      "way-out" => &[
        "clients=10.0.0.0/8",
        "allow=*.crates.io",
        "allow=example.com",
      ],
      "console" => &["host=a.test", "contact=me@a.test", "admin=sam"],
      "files" | "php" => &["host=a.test", "folder=/var/www", "contact=me@a.test"],
      "sign-in" => &[
        "host=a.test",
        "to=127.0.0.1:3000",
        "contact=me@a.test",
        "issuer=https://id.test",
        "client=wiki",
      ],
      _ => &["host=a.test", "to=127.0.0.1:3000", "contact=me@a.test"],
    }
  }

  #[test]
  fn each_template_is_a_good_config() {
    for (name, text) in TEMPLATES {
      let config = fill(name, words(name)).expect("all values are there");
      Config::parse_for(&config, "a").expect(name);
      assert!(!config.contains("#:") && !config.contains("...>"), "{name}");
      assert!(text.lines().all(|line| line.len() < 230), "{name}");
    }
  }

  #[test]
  fn each_template_uses_all_its_values_and_no_others() {
    for (name, _) in TEMPLATES {
      let template = Template::find(name).expect("it is there");
      for value in &template.values {
        let dots = if value.is_list { "..." } else { "" };
        let place = format!("<{}{dots}>", value.name);
        assert!(template.config.contains(&place), "{name}: {place}");
      }
      let filled = fill(name, words(name)).expect("all values are there");
      let left = filled.lines().find(|line| {
        let after = line.split_once('<').map(|(_, after)| after);
        after.is_some_and(|after| after.starts_with(|c: char| c.is_ascii_lowercase()))
      });
      assert!(
        left.is_none_or(|line| line.contains("<this computer>")),
        "{name}: {left:?}"
      );
    }
  }

  #[test]
  fn several_values_become_a_list() {
    let config = fill("first", &["to=a:1", "to=b:2"]).expect("a config");
    assert!(config.contains("servers = [\"a:1\", \"b:2\"]"), "{config}");
    assert!(config.contains("listen = \"127.0.0.1:18473\""), "{config}");
  }

  #[test]
  fn says_what_is_wrong_with_the_values() {
    for (name, words, reason) in [
      ("nothing", &["to=a:1"][..], "no template"),
      ("first", &[], "to is missing"),
      ("first", &["a:1"], "name=value"),
      ("first", &["to=a:1", "too=b:2"], "nobody asked"),
      ("first", &["to=a:1", "listen=a:2", "listen=a:3"], "twice"),
      ("first", &["to=a\"]\nx = [\""], "can't be"),
      ("first", &["to=${secret}"], "can't be"),
      ("first", &["to="], "can't be"),
    ] {
      let error = fill(name, words).expect_err(reason);
      assert!(error.contains(reason), "{error}");
    }
  }

  #[test]
  fn the_list_has_every_template_with_what_it_needs() {
    let list = list();
    for (name, _) in TEMPLATES {
      assert!(list.contains(&format!("\n{name}\n")), "{list}");
    }
    assert!(list.contains("host=…") && list.contains("[listen=127.0.0.1:18473]"));
  }

  #[test]
  fn never_writes_over_a_file() {
    let file = std::env::temp_dir().join(format!("limentin-{}-new.toml", std::process::id()));
    let name = file.display().to_string();
    write_new("first", &name, &["to=a:1"]).expect("a new file");
    write_new("first", &name, &["to=b:2"]).expect_err("it is there already");
    let text = std::fs::read_to_string(&file).expect("the file");
    std::fs::remove_file(&file).expect("the file");
    assert!(text.contains("a:1") && !text.contains("b:2"));
  }

  #[test]
  fn takes_the_place_of_the_config_that_a_package_brings() {
    let file = std::env::temp_dir().join(format!("limentin-{}-old.toml", std::process::id()));
    let name = file.display().to_string();
    let of_the_package = with_folders_below(HOMEBREW, OF_THE_PACKAGE);
    std::fs::write(&file, &of_the_package).expect("a file");
    let next = write_new("first", &name, &["to=a:1"]).expect("nobody misses it");
    assert!(next.ends_with("limentin reload"), "{next}");
    let text = std::fs::read_to_string(&file).expect("the file");
    assert!(
      text.contains(&with_folders_below(HOMEBREW, SOCKET_OF_THE_PACKAGE)),
      "{text}"
    );
    std::fs::write(&file, of_the_package + "\n# mine\n").expect("a file");
    write_new("first", &name, &["to=b:2"]).expect_err("somebody has changed it");
    std::fs::remove_file(&file).expect("the file");
  }

  #[test]
  fn the_config_of_the_package_is_good() {
    Config::parse_for(OF_THE_PACKAGE, "a").expect("a good config");
  }

  #[test]
  fn homebrew_has_all_folders_in_its_own() {
    let config = with_folders_below(Some("/opt/homebrew"), OF_THE_PACKAGE);
    assert!(config.contains("\"/opt/homebrew/var/run/limentin/admin.sock\""));
    assert!(config.contains("\"/opt/homebrew/var/log/limentin/changes.log\""));
    let console = fill("console", words("console")).expect("all values are there");
    let there = with_folders_below(Some("/opt/homebrew"), &console);
    assert!(there.contains("/opt/homebrew/etc/limentin/console-keys"));
    assert!(
      !there.contains("\"/var") && !there.contains("\"/run"),
      "{there}"
    );
  }
}
