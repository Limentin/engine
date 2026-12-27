#![cfg(test)]

mod tests {
  use limentin_config::Config;

  fn check(rule: &str) -> Result<Config, String> {
    let text = format!(
      r#"
      [[tables]]
      name = "kinds"
      by = "${{status}}"
      entries = {{ "404" = "gone" }}

      [[tables]]
      name = "friends"
      by = "${{client}}"
      entries = {{ "10.0.0.1" = "yes" }}

      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:18473"
      rules = [{{ {rule} }}]
      routes = [{{ path = "/", pool = "p" }}]

      [[pools]]
      name = "p"
      servers = ["127.0.0.1:18474"]
      "#
    );
    Config::parse(&text).map_err(|error| error.to_string())
  }

  #[test]
  fn a_table_about_the_answer_is_only_for_the_answer() {
    for rule in [
      "when = \"table.friends == 'yes'\", pool = \"p\"",
      "headers = { set = { x-friend = \"${table.friends}\" } }",
      "when = \"table.kinds == 'gone'\", answer = { text = \"nothing here\" }",
      "answer_headers = { set = { x-kind = \"${table.kinds}\" } }",
    ] {
      check(rule).expect(rule);
    }
    for rule in [
      "when = \"table.kinds == 'gone'\", pool = \"p\"",
      "headers = { set = { x-kind = \"${table.kinds}\" } }",
    ] {
      let error = check(rule).expect_err(rule);
      assert!(error.contains("answer"), "{error}");
    }
  }
}
