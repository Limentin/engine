//! Several gateways that work together: who they are, and what differs between them.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use http::uri::Authority;
use limentin_base::Name;
use serde::Deserialize;

use crate::ConfigError;
use crate::check::{Result, check_name, seconds, wrong};
use crate::file_cluster as file;

const MOST_MEMBERS: usize = 32;
const PLACE: &str = "${gateway.";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Cluster {
  /// The name of this gateway.
  pub name: Name,
  /// For the others, over TCP and UDP.
  pub listen: SocketAddr,
  /// Whoever knows it belongs to them.
  pub secret_file: PathBuf,
  pub members: Members,
  /// How long nothing may come from one until it counts as gone.
  pub silence: Duration,
  /// Whether a change of the config on one gateway is a change on all.
  pub same_config: bool,
  /// One of the gateways has each of these, and another one when that one is gone.
  pub addresses: Vec<SharedAddress>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedAddress {
  pub address: IpAddr,
  /// Of its network, in bits.
  pub prefix: u8,
  pub interface: String,
  /// The gateway that has it whenever it is there. Otherwise it stays where it is.
  pub first: Option<Name>,
  /// Those that can have it, such as all of one site. None means all.
  pub gateways: Vec<Name>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Members {
  /// All of them with where they are, this gateway too.
  Listed(Vec<(Name, Authority)>),
  /// All addresses of a name in DNS.
  Dns(Authority),
}

/// Only what has to be known before the rest of a config can be read.
#[derive(Deserialize)]
struct Early {
  cluster: Option<EarlyCluster>,
}

#[derive(Deserialize)]
struct EarlyCluster {
  #[serde(default)]
  members: Vec<EarlyMember>,
}

#[derive(Deserialize)]
struct EarlyMember {
  name: String,
  #[serde(default)]
  values: BTreeMap<String, String>,
}

/// The config as the gateway `name` means it: with its own values where the others have theirs.
pub fn for_gateway<'a>(text: &'a str, name: &str) -> Result<Cow<'a, str>> {
  if !text.contains(PLACE) {
    return Ok(Cow::Borrowed(text));
  }
  let early: Early = toml::from_str(text).map_err(|error| ConfigError(error.to_string()))?;
  let members = early.cluster.map(|cluster| cluster.members);
  let mut members = members.unwrap_or_default().into_iter();
  let values = members.find(|member| member.name == name);
  let values = values.map(|member| member.values).unwrap_or_default();
  let mut filled = String::with_capacity(text.len());
  let mut rest = text;
  while let Some((before, after)) = rest.split_once(PLACE) {
    let Some((key, after)) = after.split_once('}') else {
      return wrong(format!("{PLACE} without its end }}"));
    };
    let value = match key {
      "name" => name,
      _ => values.get(key).map(String::as_str).ok_or_else(|| {
        ConfigError(format!(
          "{PLACE}{key}}}: the gateway {name:?} has no such value in its entry of cluster.members"
        ))
      })?,
    };
    // It stands between quotes, and must not end them.
    if value.contains(['"', '\'', '\\']) || value.contains(char::is_control) {
      return wrong(format!(
        "{PLACE}{key}}} can't have quotes, backslashes or line breaks in it"
      ));
    }
    filled.push_str(before);
    filled.push_str(value);
    rest = after;
  }
  filled.push_str(rest);
  Ok(Cow::Owned(filled))
}

pub fn check_cluster(cluster: file::Cluster, name: &str) -> Result<Cluster> {
  let place = |text: &str| {
    let place = text.parse::<Authority>().ok();
    let place = place.filter(|place| place.port_u16().is_some() && !text.contains('@'));
    place.ok_or_else(|| {
      ConfigError(format!(
        "cluster: {text:?} is no address with a port, such as 10.0.0.1:7946"
      ))
    })
  };
  let own = check_name("cluster: this gateway is", name)?;
  let (members, address) = match (cluster.members_from, cluster.members) {
    (Some(from), members) if members.is_empty() => {
      let from = place(&from)?;
      let port = from.port_u16().unwrap_or_default();
      (Members::Dns(from), SocketAddr::from(([0, 0, 0, 0], port)))
    }
    (None, members) if !members.is_empty() => {
      let mut names = HashSet::new();
      let mut all = Vec::new();
      if members.len() > MOST_MEMBERS {
        return wrong(format!("cluster: at most {MOST_MEMBERS} members"));
      }
      for member in members {
        let name = check_name("cluster: member", &member.name)?;
        if !names.insert(name.clone()) {
          return wrong(format!("cluster: two members are named {name}"));
        }
        if member.values.contains_key("name") {
          return wrong(format!(
            "cluster: member {name}: the value name is there already"
          ));
        }
        all.push((name, place(&member.address)?));
      }
      let mine = all.iter().find(|(name, _)| *name == own);
      let Some((_, mine)) = mine else {
        return wrong(format!(
          "cluster: this gateway is {own}, which is no member. `--name` says which one it is, and \
           without it, it is the name of the computer"
        ));
      };
      let port = mine.port_u16().unwrap_or_default();
      let address = mine.as_str().parse();
      let address = address.unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], port)));
      (Members::Listed(all), address)
    }
    _ => {
      return wrong("cluster: it needs either members or members_from".to_owned());
    }
  };
  let listen = match cluster.listen {
    None => address,
    Some(text) => text
      .parse()
      .map_err(|_| ConfigError("cluster: listen is an address such as 0.0.0.0:7946".to_owned()))?,
  };
  let addresses = check_addresses(cluster.addresses, &members)?;
  Ok(Cluster {
    addresses,
    name: own,
    listen,
    secret_file: PathBuf::from(cluster.secret_file),
    members,
    same_config: cluster.same_config,
    silence: seconds("cluster: silence_seconds", cluster.silence_seconds)?,
  })
}

fn check_addresses(all: Vec<file::SharedAddress>, members: &Members) -> Result<Vec<SharedAddress>> {
  let mut checked: Vec<SharedAddress> = Vec::new();
  for one in all {
    let text = &one.address;
    let both = text.split_once('/').and_then(|(address, prefix)| {
      let address: IpAddr = address.parse().ok()?;
      let most = if address.is_ipv4() { 32 } else { 128 };
      let prefix = prefix.parse().ok().filter(|prefix| *prefix <= most)?;
      Some((address, prefix))
    });
    let Some((address, prefix)) = both else {
      return wrong(format!(
        "cluster: {text:?} is no address with the size of its network, such as 192.0.2.10/24"
      ));
    };
    if checked.iter().any(|other| other.address == address) {
      return wrong(format!("cluster: {address} is there twice"));
    }
    let first = one.first.as_deref();
    let first = first.map(|first| check_name("cluster: first", first));
    let first = first.transpose()?;
    let gateways = one.gateways.iter();
    let gateways = gateways.map(|name| check_name("cluster: gateways", name));
    let gateways = gateways.collect::<Result<Vec<_>>>()?;
    if let Members::Listed(members) = members {
      let is_member = |name: &Name| members.iter().any(|(member, _)| member == name);
      if let Some(stranger) = first.iter().chain(&gateways).find(|name| !is_member(name)) {
        return wrong(format!("cluster: {address}: {stranger} is no member"));
      }
    }
    if let Some(first) = &first
      && !gateways.is_empty()
      && !gateways.contains(first)
    {
      return wrong(format!(
        "cluster: {address}: {first} is first, but not one of its gateways"
      ));
    }
    checked.push(SharedAddress {
      address,
      prefix,
      interface: one.interface,
      first,
      gateways,
    });
  }
  Ok(checked)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::Config;

  const TEXT: &str = r#"
    [cluster]
    secret_file = "/etc/secret"
    members = [
      { name = "a", address = "10.0.0.1:7946", values = { web = "10.0.0.1:80" } },
      { name = "b", address = "b.test:7947", values = { web = "10.0.0.2:80" } },
    ]
    [admin]
    socket = "/run/${gateway.name}.sock"
    [[virtual_servers]]
    name = "shop"
    listen = "${gateway.web}"
    routes = [{ path = "/", pool = "p" }]
    [[pools]]
    name = "p"
    servers = ["10.0.0.9:80"]
  "#;

  #[test]
  fn each_gateway_has_its_own_values_in_the_same_config() {
    for (name, web, listen) in [
      ("a", "10.0.0.1:80", "10.0.0.1:7946"),
      ("b", "10.0.0.2:80", "0.0.0.0:7947"),
    ] {
      let config = Config::parse_for(TEXT, name).expect("a config");
      let socket = config.admin_socket.expect("a socket");
      assert_eq!(socket, PathBuf::from(format!("/run/{name}.sock")));
      let server = config.virtual_servers.first().expect("one");
      assert_eq!(server.listen, [web.parse().expect("an address")]);
      let cluster = config.cluster.expect("a cluster");
      assert_eq!(cluster.listen, listen.parse().expect("an address"));
    }
  }

  #[test]
  fn refuses_what_cannot_work() {
    let cases = [
      ("name = \"b\"", "name = \"a\"", "two members are named a"),
      ("name = \"a\"", "name = \"c\"", "\"a\" has no such value"),
      ("10.0.0.1:7946", "10.0.0.1", "no address with a port"),
      ("10.0.0.1:80", "10.0.0.1\\\"", "can't have quotes"),
      ("{ web = \"10.0.0.1:80\" }", "{}", "has no such value"),
      (
        "members = [",
        "members_from = \"x:1\"\nmembers = [",
        "either",
      ),
      (
        "{ web = \"10.0.0.1:80\" }",
        "{ web = \"10.0.0.1:80\", name = \"x\" }",
        "the value name",
      ),
    ];
    for (old, new, why) in cases {
      let text = TEXT.replacen(old, new, 1);
      let error = Config::parse_for(&text, "a").expect_err(why).to_string();
      assert!(error.contains(why), "{error}");
    }
    for (address, why) in [
      ("192.0.2.1", "size of its network"),
      ("192.0.2.1/33", "size of its network"),
      ("192.0.2.1/24\", first = \"c", "c is no member"),
      (
        "192.0.2.1/24\", gateways = [\"c\"], first = \"a",
        "c is no member",
      ),
      (
        "192.0.2.1/24\", gateways = [\"b\"], first = \"a",
        "not one of its gateways",
      ),
    ] {
      let more = format!("addresses = [{{ interface = \"eth0\", address = \"{address}\" }}]");
      let text = TEXT.replace("[admin]", &format!("{more}\n[admin]"));
      let error = Config::parse_for(&text, "a").expect_err(why).to_string();
      assert!(error.contains(why), "{error}");
    }
    let without = TEXT.replace("${gateway.web}", "10.0.0.7:80");
    let error = Config::parse_for(&without, "c").expect_err("not a member");
    assert!(error.to_string().contains("no member"), "{error}");
  }
}
