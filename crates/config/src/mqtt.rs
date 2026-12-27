//! Connected devices that speak MQTT, and the brokers behind the gateway.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use limentin_base::Name;
use limentin_expression::{Condition, Field, Moment, Template};

use crate::check::{Result, above_zero, check_listen, check_name, count, seconds, wrong};
use crate::check_rule::{Names, check_own_rule, known};
use crate::file_mqtt as file;
use crate::{Action, Balance, Key, Pool, Rule, Source, StickyBy, VirtualServer};

/// Of a whole message. The protocol has no larger ones.
const LARGEST: u32 = 268_435_455;

/// Addresses for devices, and what they may do. A route of a virtual server can lead here too, for
/// devices that come over a WebSocket.
#[derive(Clone, Debug)]
pub struct Mqtt {
  pub name: Name,
  /// Nobody else has them. Empty: only routes lead here.
  pub listen: Vec<SocketAddr>,
  pub enabled: bool,
  /// The brokers. Without it, the rules always choose one.
  pub pool: Option<Name>,
  pub same_broker_by: SameBrokerBy,
  pub passwords: Option<PathBuf>,
  /// Of the config's `[[tokens]]`. The device sends one as its password.
  pub tokens: Option<Name>,
  /// The only name that a device may have.
  pub client_is: Option<Template>,
  pub broker_login: Option<BrokerLogin>,
  /// The first that fits counts. Without any, everybody may do everything.
  pub groups: Vec<MqttGroup>,
  /// They run once, when a device has said who it is.
  pub rules: Vec<Rule>,
  pub connections: Option<usize>,
  pub connections_per_second: Option<u32>,
  /// For a device that doesn't promise to say something in time.
  pub silence: Duration,
  /// When a broker has to go, its devices leave one after the other in this time.
  pub drain: Duration,
  pub largest_message: usize,
}

/// What stays the same when a device comes back, and so leads it to the broker that knows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SameBrokerBy {
  Client,
  User,
}

/// What the broker hears instead of the name and the password of the device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrokerLogin {
  pub user: Template,
  pub password: Option<PathBuf>,
}

/// Devices with the same rights.
#[derive(Clone, Debug)]
pub struct MqttGroup {
  pub name: Name,
  pub when: Option<Condition>,
  /// Filters of topics. `None`: all topics.
  pub publish: Option<Vec<Template>>,
  pub subscribe: Option<Vec<Template>>,
  /// For each device.
  pub messages_per_second: Option<u32>,
  pub largest_message: Option<usize>,
  /// Whether a message on a foreign topic ends the connection.
  pub strict: bool,
}

pub fn check_mqtt(all: Vec<file::Mqtt>, names: &Names) -> Result<Vec<Mqtt>> {
  let mut checked = Vec::new();
  for one in all {
    checked.push(check_one(one, names)?);
  }
  Ok(checked)
}

fn check_one(one: file::Mqtt, names: &Names) -> Result<Mqtt> {
  let name = check_name("mqtt", &one.name)?;
  let what = format!("mqtt {name}");
  let limit = |name: &str| format!("{what}: {name}");
  let listen = one.listen.map(|listen| check_listen(&what, &listen.0));
  let tokens = one
    .tokens
    .map(|name| known(&what, "tokens", &name, &names.tokens));
  let tokens = tokens.transpose()?;
  let has_token = tokens.is_some();
  let pool = one
    .pool
    .map(|pool| known(&what, "pool", &pool, &names.pools));
  let pool = pool.transpose()?;
  let rules = names.rules(&what, &one.policies, one.rules)?;
  for rule in &rules {
    let has = |field: &Field| has_field(field, has_token);
    check_own_rule(rule, "mqtt", &names.not_for_mqtt, has, true)?;
  }
  let decides = |rule: &Rule| {
    let mut actions = rule.actions.iter();
    rule.when.is_none() && actions.any(|one| matches!(one, Action::Pool(_) | Action::Refuse))
  };
  if pool.is_none() && !rules.iter().any(decides) {
    return wrong(format!(
      "{what}: it needs a pool, or a rule without a condition that chooses one"
    ));
  }
  let template = |place: &str, text: &str| {
    let template = Template::parse(text).or_else(|error| wrong(format!("{place}: {error}")))?;
    check_fields(place, template.fields(), names, has_token)?;
    Ok(template)
  };
  let mut groups: Vec<MqttGroup> = Vec::new();
  for group in one.groups {
    let name = check_name("group", &group.name)?;
    let place = format!("{what}: group {name}");
    if groups.iter().any(|other| other.name == name) {
      return wrong(format!("{place}: there are two of them"));
    }
    if groups.last().is_some_and(|last| last.when.is_none()) {
      return wrong(format!(
        "{place}: the one before it has no condition, so nobody gets here"
      ));
    }
    let when = match &group.when {
      None => None,
      Some(text) => {
        let when = Condition::parse(text).or_else(|error| wrong(format!("{place}: {error}")))?;
        check_fields(&place, when.fields(), names, has_token)?;
        Some(when)
      }
    };
    let filters = |which: &str, texts: Option<Vec<String>>| {
      let place = format!("{place}: {which}");
      let read = |text: &String| {
        if !is_filter(text) {
          return wrong(format!(
            "{place}: {text:?} is no filter of topics such as plant/+/state or plant/#"
          ));
        }
        let filter = template(&place, text)?;
        if filter.uses_found() {
          return wrong(format!("{place}: {text:?}: nothing was found before it"));
        }
        Ok(filter)
      };
      let filters = texts.map(|texts| texts.iter().map(read).collect::<Result<Vec<_>>>());
      filters.transpose()
    };
    groups.push(MqttGroup {
      publish: filters("publish", group.publish)?,
      subscribe: filters("subscribe", group.subscribe)?,
      messages_per_second: group
        .messages_per_second
        .map(|most| above_zero(&format!("{place}: messages_per_second"), most))
        .transpose()?,
      largest_message: group
        .largest_message_bytes
        .map(|most| check_largest(&place, most))
        .transpose()?,
      strict: match group.refused_messages.as_str() {
        "drop" => false,
        "disconnect" => true,
        other => {
          return wrong(format!(
            "{place}: refused_messages is drop or disconnect, not {other:?}"
          ));
        }
      },
      when,
      name,
    });
  }
  let broker_login = match one.broker_login {
    None => None,
    Some(login) => Some(BrokerLogin {
      user: template(&limit("broker_login"), &login.user)?,
      password: login.password_file.map(PathBuf::from),
    }),
  };
  let client_is = one.client_is.as_deref();
  let client_is = client_is.map(|text| template(&limit("client_is"), text));
  let client_is = client_is.transpose()?;
  if let Some(name) = &client_is
    && name.fields().any(|field| *field == Field::MqttClient)
  {
    return wrong(format!(
      "{what}: client_is compares the name of a client with something else, not with itself"
    ));
  }
  Ok(Mqtt {
    listen: listen.transpose()?.unwrap_or_default(),
    enabled: one.enabled,
    pool,
    same_broker_by: match one.same_broker_by.as_str() {
      "client" => SameBrokerBy::Client,
      "user" => SameBrokerBy::User,
      other => {
        return wrong(format!(
          "{what}: same_broker_by is client or user, not {other:?}"
        ));
      }
    },
    passwords: one.passwords.map(PathBuf::from),
    tokens,
    client_is,
    broker_login,
    groups,
    rules,
    connections: one
      .connections
      .map(|most| count(&limit("connections"), most))
      .transpose()?,
    connections_per_second: one
      .connections_per_second
      .map(|most| above_zero(&limit("connections_per_second"), most))
      .transpose()?,
    silence: seconds(&limit("silence_seconds"), one.silence_seconds)?,
    drain: seconds(&limit("drain_seconds"), one.drain_seconds)?,
    largest_message: check_largest(&what, one.largest_message_bytes)?,
    name,
  })
}

fn check_largest(place: &str, bytes: u32) -> Result<usize> {
  if bytes > LARGEST {
    return wrong(format!(
      "{place}: largest_message_bytes is at most {LARGEST}, which is all that MQTT can do"
    ));
  }
  count(&format!("{place}: largest_message_bytes"), bytes)
}

/// Whether wildcards are where they may be. Values fill one level or a part of it, and what they
/// are is looked at when a device comes.
fn is_filter(text: &str) -> bool {
  let count = text.split('/').count();
  let mut levels = text.split('/').enumerate();
  let is_good = levels.all(|(index, level)| match level {
    "#" => index + 1 == count,
    "+" => true,
    level => !level.contains(['+', '#']),
  });
  is_good && !text.is_empty()
}

fn has_field(field: &Field, has_token: bool) -> bool {
  field.is_for_mqtt() && (has_token || !matches!(field, Field::Token(_)))
}

/// For what is decided before the rules, when a device has said who it is.
fn check_fields<'a>(
  place: &str,
  fields: impl Iterator<Item = &'a Field>,
  names: &Names,
  has_token: bool,
) -> Result<()> {
  for field in fields {
    names.fields(place, std::iter::once(field))?;
    let is_there = match field {
      Field::Table(name) => !names.not_for_mqtt.contains(&("table", name.clone())),
      Field::Split(name) => !names.not_for_mqtt.contains(&("split", name.clone())),
      Field::Counter(name) => !names.not_for_mqtt.contains(&("counter", name.clone())),
      // It is what comes out of this.
      Field::MqttGroup => false,
      field => has_field(field, has_token) && field.moment() == Moment::Request,
    };
    if !is_there {
      return wrong(format!(
        "{place}: {} isn't known when a device comes",
        field.name()
      ));
    }
  }
  Ok(())
}

/// Whether the addresses are free, the routes lead somewhere, and the brokers can be reached.
/// `others` are the addresses of everybody else.
pub fn check_mqtt_places(
  all: &[Mqtt],
  others: &HashSet<SocketAddr>,
  servers: &[VirtualServer],
  pools: &[Pool],
) -> Result<()> {
  let mut taken = HashSet::new();
  for one in all {
    let what = format!("mqtt {}", one.name);
    for listen in one.listen.iter().filter(|_| one.enabled) {
      if others.contains(listen) || !taken.insert(*listen) {
        return wrong(format!("{what}: {listen} is already taken"));
      }
    }
    let chosen = one.rules.iter().flat_map(|rule| &rule.actions);
    let chosen = chosen.filter_map(|action| match action {
      Action::Pool(pool) => Some(pool),
      _ => None,
    });
    for name in one.pool.iter().chain(chosen) {
      let mut pools = pools.iter();
      let Some(pool) = pools.find(|pool| pool.name == *name) else {
        continue;
      };
      check_brokers(&what, pool)?;
    }
  }
  for server in servers {
    for route in &server.routes {
      if let Some(name) = &route.mqtt
        && !all.iter().any(|one| one.name == *name)
      {
        return wrong(format!(
          "virtual server {}: route {}: there is no mqtt named {name}",
          server.name, route.path
        ));
      }
    }
  }
  Ok(())
}

fn check_brokers(what: &str, pool: &Pool) -> Result<()> {
  let name = &pool.name;
  let asks_for_requests = match (&pool.balance, pool.sticky.as_ref().map(|sticky| &sticky.by)) {
    (Balance::Hash(key), _) | (_, Some(StickyBy::Table { key, .. })) => *key != Key::Client,
    (Balance::HashText(_), _) | (_, Some(StickyBy::OwnCookie(_))) => true,
    _ => false,
  };
  if asks_for_requests {
    return wrong(format!(
      "{what}: pool {name} looks at requests, and same_broker_by already says who goes where"
    ));
  }
  if pool.fastcgi.is_some() {
    return wrong(format!(
      "{what}: pool {name} has fastcgi, which is for virtual servers"
    ));
  }
  if pool.source == Source::Client {
    return wrong(format!(
      "{what}: pool {name} has source = \"client\", which is only for streams"
    ));
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use crate::{Config, SameBrokerBy};

  const GOOD: &str = r#"
    [[limiters]]
    name = "each"
    by = "${mqtt.client}"
    requests = 10
    [[mqtt]]
    name = "devices"
    listen = "127.0.0.1:18473"
    pool = "brokers"
    client_is = "${tls.client_name}"
    same_broker_by = "user"
    broker_login = { user = "gateway", password_file = "secret" }
    rules = [{ when = "mqtt.group == \"pumps\"", limit = "each" }]
    [[mqtt.groups]]
    name = "pumps"
    when = "mqtt.client ~ \"^pump-\""
    publish = ["plant/${mqtt.client}/#"]
    subscribe = ["plant/+/news"]
    refused_messages = "disconnect"
    [[pools]]
    name = "brokers"
    servers = ["127.0.0.1:1883"]
    [[virtual_servers]]
    name = "web"
    listen = "127.0.0.1:18474"
    routes = [{ path = "/mqtt", mqtt = "devices" }]
  "#;

  fn check(text: &str) -> Result<Config, String> {
    Config::parse(text).map_err(|error| error.to_string())
  }

  #[test]
  fn reads_devices_and_their_groups() {
    let config = check(GOOD).expect("a good config");
    let devices = config.mqtt.first().expect("one");
    assert_eq!(devices.same_broker_by, SameBrokerBy::User);
    let group = devices.groups.first().expect("one");
    assert!(group.strict);
    let publish = group.publish.as_ref().and_then(|all| all.first());
    assert_eq!(
      publish.map(crate::Template::text),
      Some("plant/${mqtt.client}/#")
    );
    let mut addresses = config.listeners.iter().map(|one| one.address.port());
    assert!(addresses.any(|port| port == 18473));
  }

  #[test]
  fn a_server_of_scripts_is_no_broker() {
    let scripts = "servers = [\"127.0.0.1:1883\"]\n    fastcgi = { folder = \"/srv\" }";
    let wrong =
      check(&GOOD.replace("servers = [\"127.0.0.1:1883\"]", scripts)).expect_err("scripts");
    assert!(wrong.contains("has fastcgi"), "{wrong}");
  }

  #[test]
  fn refuses_what_can_not_work() {
    for (from, to, words) in [
      (
        "pool = \"brokers\"\n    client",
        "client",
        "it needs a pool",
      ),
      ("plant/+/news", "plant+/news", "no filter"),
      ("plant/+/news", "#/news", "no filter"),
      ("plant/+/news", "${host}/news", "isn't known"),
      ("plant/+/news", "${token.sub}/news", "isn't known"),
      ("plant/+/news", "${mqtt.group}/news", "isn't known"),
      ("${tls.client_name}", "${mqtt.client}", "not with itself"),
      ("\"user\"", "\"host\"", "client or user"),
      ("\"disconnect\"", "\"wait\"", "drop or disconnect"),
      (
        "by = \"${mqtt.client}\"",
        "by = \"${path}\"",
        "doesn't have",
      ),
      ("mqtt.group ==", "path ==", "has no path"),
      ("127.0.0.1:18474", "127.0.0.1:18473", "already taken"),
      (
        "mqtt = \"devices\"",
        "mqtt = \"others\"",
        "there is no mqtt",
      ),
      (
        "servers = [\"127.0.0.1:1883\"]",
        "servers = [\"127.0.0.1:1883\"]\nbalance = \"hash\"\nhash = \"path\"",
        "same_broker_by",
      ),
    ] {
      let config = GOOD.replace(from, to);
      assert_ne!(config, GOOD, "{from}");
      let error = check(&config).expect_err(words);
      assert!(error.contains(words), "{words}: {error}");
    }
  }
}
