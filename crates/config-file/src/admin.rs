use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Admin {
  pub socket: Option<String>,
  pub users: Vec<User>,
  pub change_log: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
  pub name: String,
  pub role: String,
}
