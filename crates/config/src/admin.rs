//! Who may do what with the config API.

use std::collections::HashMap;
use std::path::PathBuf;

use crate::check::{Result, wrong};
use crate::file_admin as file;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Admin {
  /// For whoever comes over a route with `admin`. Whoever can open the socket may do everything.
  pub users: HashMap<String, Role>,
  /// Gets a line for each change.
  pub change_log: Option<PathBuf>,
}

/// Each one may do what those before it may.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Role {
  /// Sees everything and changes nothing.
  Viewer,
  /// Changes what belongs to every day: servers, tables, caches and who is signed in.
  Operator,
  /// Changes the config and the program.
  Admin,
}

impl Role {
  #[must_use]
  pub fn name(self) -> &'static str {
    match self {
      Self::Viewer => "viewer",
      Self::Operator => "operator",
      Self::Admin => "admin",
    }
  }
}

pub fn check_admin(admin: file::Admin) -> Result<Admin> {
  let mut users = HashMap::new();
  for user in admin.users {
    let roles = [Role::Viewer, Role::Operator, Role::Admin];
    let role = roles.into_iter().find(|role| role.name() == user.role);
    let Some(role) = role else {
      return wrong(format!(
        "admin: {}: the role is viewer, operator or admin",
        user.name
      ));
    };
    if user.name.is_empty() || users.insert(user.name.clone(), role).is_some() {
      return wrong(format!("admin: the user {:?} is there twice", user.name));
    }
  }
  Ok(Admin {
    users,
    change_log: admin.change_log.map(PathBuf::from),
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::Config;

  fn config(admin: &str) -> Result<Config> {
    Config::parse(&format!(
      r#"
      [admin]
      {admin}
      [[virtual_servers]]
      name = "api"
      listen = "127.0.0.1:0"
      routes = [{{ path = "/", admin = true }}]
      "#
    ))
  }

  #[test]
  fn users_have_a_role_and_each_can_do_more_than_the_one_before() {
    let text = "users = [{ name = \"ann\", role = \"operator\" }]";
    let config = config(text).expect("a config");
    assert_eq!(config.admin.users.get("ann"), Some(&Role::Operator));
    assert!(Role::Viewer < Role::Operator && Role::Operator < Role::Admin);
  }

  #[test]
  fn refuses_an_api_that_nobody_or_everybody_could_use() {
    for (admin, why) in [
      ("", "needs users"),
      (
        "users = [{ name = \"ann\", role = \"boss\" }]",
        "the role is",
      ),
      (
        "users = [{ name = \"a\", role = \"admin\" }, { name = \"a\", role = \"viewer\" }]",
        "twice",
      ),
    ] {
      let error = config(admin).expect_err(why).to_string();
      assert!(error.contains(why), "{error}");
    }
  }
}
