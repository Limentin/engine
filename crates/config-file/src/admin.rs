use schemars::JsonSchema;
use serde::Deserialize;

/// The config API.
#[derive(Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Admin {
  /// The Unix socket that `limentin status` and the other commands use.
  pub socket: Option<String>,
  /// Who may use the API through a route with `admin = true`.
  pub users: Vec<User>,
  /// A file that gets a line for each change, and for each that was refused.
  pub change_log: Option<String>,
}

/// Somebody who may use the config API.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct User {
  /// The name, as the rules of the route find it out.
  pub name: String,
  /// A viewer only looks. An operator also drains servers, changes tables, purges and signs people
  /// out. An admin also changes the config.
  #[schemars(extend("enum" = ["viewer", "operator", "admin"]))]
  pub role: String,
}
