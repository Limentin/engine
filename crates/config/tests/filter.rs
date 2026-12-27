#![cfg(test)]

mod tests {
  use limentin_config::Config;
  use limentin_config::*;

  fn load(more: &str) -> std::result::Result<Config, String> {
    let text = format!(
      "[[virtual_servers]]\nname = \"a\"\nlisten = \"127.0.0.1:18080\"\nroutes = [{{ path = \"/\", \
       pool = \"p\" }}]\n[[pools]]\nname = \"p\"\nservers = [\"127.0.0.1:1\"]\n{more}"
    );
    Config::parse(&text).map_err(|error| error.to_string())
  }

  #[test]
  fn a_filter_watches_unless_it_says_more() {
    let config = load("[[filters]]\nname = \"web\"").expect("a config");
    let filter = config.filters.first().expect("a filter");
    assert_eq!(filter.mode, FilterMode::Watch);
    assert_eq!(filter.longer, Longer::Refuse);
    assert_eq!(filter.answers, None);
    let attacks = filter.attacks.as_ref().expect("the usual rules");
    assert_eq!(
      (attacks.level, attacks.watch_level, attacks.score),
      (1, 1, 5)
    );
  }

  #[test]
  fn exceptions_name_rules_paths_and_fields() {
    let except = "[[filters]]\nname = \"web\"\nexcept = [{ rule = 942100 }, { rule = \
                  \"942000-942999\", path = \"/a/*\" }, { rule = \"attack-sqli\", field = \
                  \"value.json.text\" }]";
    let config = load(except).expect("a config");
    let exceptions = &config.filters.first().expect("a filter").exceptions;
    let rules: Vec<_> = exceptions.iter().map(|one| one.rule.clone()).collect();
    assert_eq!(
      rules,
      [
        Some(RuleChoice::Numbers(942_100, 942_100)),
        Some(RuleChoice::Numbers(942_000, 942_999)),
        Some(RuleChoice::Named("attack-sqli".to_owned())),
      ]
    );
  }

  #[test]
  fn what_makes_no_sense_is_refused() {
    for (more, wanted) in [
      ("[[filters]]\nname = \"off\"", "can't be named off"),
      ("[[filters]]\nname = \"a\"\nmode = \"on\"", "watch or block"),
      (
        "[[filters]]\nname = \"a\"\nattacks = false",
        "looks for nothing",
      ),
      (
        "[[filters]]\nname = \"a\"\nlevel = 5",
        "level is from 1 to 4",
      ),
      (
        "[[filters]]\nname = \"a\"\nlevel = 2\nwatch_level = 1",
        "watch_level",
      ),
      (
        "[[filters]]\nname = \"a\"\nexcept = [{}]",
        "turn off everything",
      ),
      (
        "[[filters]]\nname = \"a\"\nexcept = [{ field = \"value.a'b\" }]",
        "a letter that it can't have",
      ),
      (
        "[[filters]]\nname = \"a\"\nexcept = [{ rule = \"5-3\" }]",
        "a rule is a number",
      ),
      (
        "[[filters]]\nname = \"a\"\nsettings = { \"x,y\" = 1 }",
        "is no name such as",
      ),
      (
        "[[bots]]\nname = \"a\"\nchallenge = false",
        "needs known bots",
      ),
      (
        "[[bots]]\nname = \"a\"\nknown = [{ name = \"g\", agent = \"g\" }]",
        "anybody can take its name",
      ),
      ("[[bots]]\nname = \"a\"\nwork_bits = 60", "work_bits"),
    ] {
      let error = load(more).err().unwrap_or_default();
      assert!(error.contains(wanted), "{more}: {error}");
    }
  }
}
