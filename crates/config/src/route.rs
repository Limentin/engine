use std::fmt;

use limentin_base::Name;
use limentin_config_rules::{GoTo, Rule};
use limentin_expression::RegularExpression;

use crate::check::{Result, check_name, check_path, wrong};
use crate::{Route, VirtualServer, file};

/// Which paths a route is for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Fits {
  /// `/api` and `/api/x`, not `/apix`. Doesn't end with a slash, except `/` itself.
  Below(String),
  /// Only this one, which may end with a slash.
  Exact(String),
  /// Everything that starts like this, `/apix` too.
  Start(String),
  Matching {
    pattern: RegularExpression,
    /// Paths that it isn't for, although they fit.
    except: Option<RegularExpression>,
  },
  /// None. Rules and files send requests here by its name.
  Nothing,
}

impl fmt::Display for Fits {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Below(path) | Self::Exact(path) => f.write_str(path),
      Self::Start(path) => write!(f, "{path}*"),
      Self::Matching { pattern, .. } => f.write_str(pattern.text()),
      Self::Nothing => Ok(()),
    }
  }
}

impl Route {
  /// What `strip_prefix` takes away.
  #[must_use]
  pub fn prefix(&self) -> &str {
    match &self.fits {
      Fits::Below(path) | Fits::Start(path) => path,
      Fits::Exact(_) | Fits::Matching { .. } | Fits::Nothing => "",
    }
  }

  /// Whether requests may go on somewhere else from here.
  #[must_use]
  pub fn can_jump(&self) -> bool {
    self.jumps().next().is_some()
  }

  fn jumps(&self) -> impl Iterator<Item = &GoTo> {
    let otherwise = self
      .files
      .iter()
      .filter_map(|files| files.otherwise.as_ref());
    otherwise.chain(jumps(&self.rules))
  }
}

fn jumps(rules: &[Rule]) -> impl Iterator<Item = &GoTo> {
  rules.iter().filter_map(Rule::jump)
}

pub fn check_fits(server: &Name, route: &file::Route) -> Result<Fits> {
  let what = format!("virtual server {server}");
  let fits = match (&route.path, &route.matches) {
    (Some(_), Some(_)) => {
      return wrong(format!("{what}: a route has a path or matches, not both"));
    }
    (Some(path), None) if route.exact => {
      check_path(server, path)?;
      Fits::Exact(path.clone())
    }
    (Some(path), None) => match path.strip_suffix('*') {
      Some(start) => {
        check_path(server, start)?;
        Fits::Start(start.to_owned())
      }
      None => Fits::Below(check_path(server, path)?),
    },
    (None, Some(pattern)) => {
      let parse = |key: &str, text: &String| {
        RegularExpression::parse(text).or_else(|error| wrong(format!("{what}: {key}: {error}")))
      };
      let except = route.except.as_ref();
      Fits::Matching {
        pattern: parse("matches", pattern)?,
        except: except.map(|text| parse("except", text)).transpose()?,
      }
    }
    (None, None) if route.name.is_some() => Fits::Nothing,
    (None, None) => {
      return wrong(format!(
        "{what}: a route needs a path, or matches with a regular expression, or a name"
      ));
    }
  };
  if route.except.is_some() && !matches!(fits, Fits::Matching { .. }) {
    return wrong(format!("{what}: route {fits}: except needs matches"));
  }
  let has_prefix = matches!(fits, Fits::Below(_) | Fits::Start(_));
  if route.exact && !matches!(fits, Fits::Exact(_)) {
    return wrong(format!("{what}: route {fits}: exact needs a path"));
  }
  if route.strip_prefix && !has_prefix {
    return wrong(format!(
      "{what}: route {fits}: strip_prefix makes no sense for {}",
      match fits {
        Fits::Exact(_) => "an exact path",
        _ => "a route without a path",
      }
    ));
  }
  if route.before_matches && !has_prefix {
    return wrong(format!(
      "{what}: route {fits}: before_matches is for a path with something below it"
    ));
  }
  Ok(fits)
}

/// The name that a route may have.
pub fn check_route_name(route: &file::Route) -> Result<Option<Name>> {
  let name = route.name.as_ref();
  name.map(|name| check_name("route", name)).transpose()
}

/// Whether requests only go on to routes that are there.
pub fn check_jumps(server: &VirtualServer) -> Result<()> {
  let check = |place: &str, to: &GoTo| match to {
    GoTo::Route(name)
      if !server
        .routes
        .iter()
        .any(|one| one.name.as_ref() == Some(name)) =>
    {
      wrong(format!(
        "virtual server {}{place}: it has no route with the name {name}",
        server.name
      ))
    }
    _ => Ok(()),
  };
  jumps(&server.rules).try_for_each(|to| check("", to))?;
  for route in &server.routes {
    let place = format!(": route {}", route.path);
    route.jumps().try_for_each(|to| check(&place, to))?;
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use crate::Config;

  fn check(rules: &str, routes: &str) -> Result<Config, String> {
    let text = format!(
      "[[virtual_servers]]\nname = 'v'\nlisten = '127.0.0.1:80'\nrules = [{rules}]\n\
       routes = [{routes}]\n[[pools]]\nname = 'p'\nservers = ['127.0.0.1:1']"
    );
    Config::parse(&text).map_err(|error| error.to_string())
  }

  #[test]
  fn a_route_has_one_way_to_be_chosen() {
    for (route, why) in [
      ("path = '/a', matches = 'a'", "not both"),
      ("", "a route needs a path"),
      ("matches = '('", "no regular expression"),
      ("matches = 'a', except = '('", "except: "),
      ("path = '/a', except = 'a'", "except needs matches"),
      ("matches = 'a', exact = true", "exact needs a path"),
      ("matches = 'a', strip_prefix = true", "without a path"),
      (
        "name = 'a', before_matches = true",
        "before_matches is for a path",
      ),
      (
        "path = '/a', exact = true, before_matches = true",
        "before_matches is for a path",
      ),
      ("path = '/a?*'", "is not a path"),
      ("name = 'A b', path = '/'", "route"),
    ] {
      let error = check(
        "",
        &format!("{{ {route}, pool = 'p' }}").replace("{ ,", "{"),
      );
      let error = error.expect_err(route);
      assert!(error.contains(why), "{route}: {error}");
    }
    for route in [
      "path = '/a*', strip_prefix = true",
      "path = '/a', before_matches = true",
      "matches = 'a', name = 'b'",
      "matches = 'a', except = 'b'",
      "name = 'a'",
    ] {
      assert!(
        check("", &format!("{{ {route}, pool = 'p' }}")).is_ok(),
        "{route}"
      );
    }
    let twice = "{ matches = 'a', pool = 'p' }, { matches = 'a', pool = 'p' }";
    assert!(check("", twice).is_err());
    let twice = "{ path = '/a', name = 'x', pool = 'p' }, { path = '/b', name = 'x', pool = 'p' }";
    assert!(check("", twice).is_err_and(|error| error.contains("have the name x")));
  }

  #[test]
  fn requests_only_go_on_to_routes_that_are_there() {
    let end = "{ name = 'end', pool = 'p' }, { path = '/', rules = [{ go_to = 'end' }] }";
    assert!(check("{ go_to = 'end' }", end).is_ok());
    assert!(check("{ go_to = '/x/${host}' }", end).is_ok());
    assert!(check("{ go_to = 'other' }", end).is_err_and(|error| error.contains("no route")));
    let files = "{ path = '/f', files = { folder = '/f', otherwise = 'other' } }";
    let error = check("", files).expect_err("no such route");
    assert!(error.contains("no route with the name other"), "{error}");
    let both = "{ path = '/f', pool = 'p', files = { folder = '/f', otherwise = '/' } }";
    assert!(check("", both).is_err_and(|error| error.contains("not to both")));
    let script = "{ path = '/f', files = { folder = '/f', fallback = '/a.php' } }";
    assert!(check("", script).is_err_and(|error| error.contains("is a script")));
    let after = "{ when = 'status == 404', go_to = '${answer.x-to}' }";
    assert!(check(after, end).is_ok());
    let after = "{ when = 'status == 404', go_to = 'end', answer_headers = { remove = ['a'] } }";
    assert!(check(after, end).is_err_and(|error| error.contains("nothing else")));
    let early = "{ go_to = '${answer.x-to}' }";
    assert!(check(early, end).is_err_and(|error| error.contains("isn't there yet")));
    let second = "{ go_to = 'end', redirect = '/' }";
    assert!(check(second, end).is_err_and(|error| error.contains("only one of")));
  }
}
