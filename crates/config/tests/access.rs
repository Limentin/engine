#![cfg(test)]

mod tests {
  use limentin_config::{Action, Config};

  fn config(rule: &str, more: &str) -> std::result::Result<Config, String> {
    let text = format!(
      "{more}\n[[virtual_servers]]\nname = \"a\"\nlisten = \"127.0.0.1:1\"\n\
       routes = [{{ path = \"/\", pool = \"p\", rules = [{rule}] }}]\n\
       [[pools]]\nname = \"p\"\nservers = [\"127.0.0.1:2\"]\n"
    );
    Config::parse(&text).map_err(|error| error.to_string())
  }

  fn refused(rule: &str, more: &str, because: &str) {
    let error = config(rule, more).expect_err(because);
    assert!(error.contains(because), "{error}");
  }

  const TOKENS: &str = "[[tokens]]\nname = \"t\"\nissuer = \"https://id.test\"\n";

  #[test]
  fn a_public_key_is_never_a_secret() {
    let good = format!("{TOKENS}audience = \"a\"\n");
    let config = config("{ token = \"t\" }", &good).expect("a config");
    let tokens = config.tokens.first().expect("tokens");
    assert!(tokens.algorithms.iter().all(|one| !one.is_shared()));
    refused("{ token = \"t\" }", TOKENS, "it needs audience");
    let shared = format!("{good}algorithms = [\"RS256\", \"HS256\"]\n");
    refused("{ token = \"t\" }", &shared, "needs a secret_file");
    let mixed = format!("{good}secret_file = \"s\"\nalgorithms = \"RS256\"\n");
    refused("{ token = \"t\" }", &mixed, "needs public keys");
    let none = format!("{good}algorithms = \"none\"\n");
    refused("{ token = \"t\" }", &none, "no algorithm \"none\"");
    refused("{ token = \"other\" }", &good, "no tokens named other");
  }

  #[test]
  fn secrets_never_travel_in_plain_text() {
    let plain = TOKENS.replace("https://id.test", "http://id.test");
    let plain = format!("{plain}audience = []\n");
    refused("{ token = \"t\" }", &plain, "with https");
    let local = plain.replace("id.test", "127.0.0.1:9");
    assert!(config("{ token = \"t\" }", &local).is_ok());
  }

  #[test]
  fn cors_with_cookies_needs_names() {
    refused(
      "{ cors = { origins = \"*\", credentials = true } }",
      "",
      "Name the origins",
    );
    assert!(config("{ cors = { origins = \"*\" } }", "").is_ok());
    refused("{ csrf = { trusted = [\"*\"] } }", "", "leave it out");
  }

  #[test]
  fn headers_can_be_left_out() {
    let rule = "{ security_headers = { frames = \"\", https_only_days = 0 } }";
    let config = config(rule, "").expect("a config");
    let server = config.virtual_servers.first().expect("one");
    let route = server.routes.first().expect("a route");
    let actions = &route.rules.first().expect("a rule").actions;
    let [Action::SecurityHeaders(headers)] = actions.as_slice() else {
      panic!("one action");
    };
    assert_eq!(headers.https_only, None);
    let names = headers.always.iter().map(|(name, _)| name.as_str());
    let names: Vec<&str> = names.collect();
    assert_eq!(names, ["x-content-type-options", "referrer-policy"]);
  }

  #[test]
  fn two_sign_ins_never_share_a_path_or_a_cookie() {
    let one = |name: &str, more: &str| {
      format!(
        "[[sign_ins]]\nname = \"{name}\"\nissuer = \"https://id.test\"\nclient_id = \"c\"\n{more}"
      )
    };
    let rule = "{ sign_in = \"a\" }";
    let both = one("a", "") + &one("b", "");
    refused(rule, &both, "the same path");
    let both = one("a", "") + &one("b", "path = \"/.b\"\n");
    refused(rule, &both, "the same cookie");
    let both = one("a", "") + &one("b", "path = \"/.b\"\ncookie = \"b\"\n");
    assert!(config(rule, &both).is_ok());
    let nobody = one("a", "scopes = [\"email\"]\n");
    refused(rule, &nobody, "without the scope openid");
    let state = one("a", "ask = { state = \"x\" }\n");
    refused(rule, &state, "it is ours");
  }

  #[test]
  fn credentials_have_one_kind() {
    let more = |text: &str| format!("[[credentials]]\nname = \"c\"\n{text}");
    let rule = "{ credentials = \"c\" }";
    assert!(config(rule, &more("value_file = \"f\"\n")).is_ok());
    refused(rule, &more(""), "it needs one of");
    refused(rule, &more("user = \"u\"\n"), "password_file");
    refused(
      rule,
      &more("value_file = \"f\"\nuser = \"u\"\npassword_file = \"p\"\n"),
      "it needs one of",
    );
    refused(rule, &more("token_url = \"https://x\"\n"), "client_id");
  }
}
