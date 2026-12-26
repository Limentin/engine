use std::net::IpAddr;

use limentin_config::{Allow, HostPattern, is_public};

use crate::{Destination, Host, Refusal};

/// What the config allows a client at one destination. If several entries fit, each adds what it
/// allows.
#[derive(Debug)]
pub struct Allowed<'a> {
  /// At least one.
  entries: Vec<&'a Allow>,
  /// The part of the config that knows the destination, such as `*.example.com`. There are only so
  /// many of them, so numbers can be kept for each.
  pub listed_as: String,
}

impl Allowed<'_> {
  /// Whether a name may lead to this address.
  #[must_use]
  pub fn may_reach(&self, address: IpAddr) -> bool {
    is_public(address) || self.entries.iter().any(|entry| is_opened(entry, address))
  }

  /// Without the next proxy.
  #[must_use]
  pub fn is_direct(&self) -> bool {
    self.entries.first().is_some_and(|entry| entry.direct)
  }
}

fn is_opened(entry: &Allow, address: IpAddr) -> bool {
  entry.private.iter().any(|one| one.contains(address))
}

/// How an entry lists a host, if it does.
fn listed(entry: &Allow, host: &Host) -> Option<String> {
  match host {
    Host::Name(name) => {
      let fits = |pattern: &&HostPattern| match pattern {
        HostPattern::Exact(exact) => exact == name,
        HostPattern::Below(end) => name.ends_with(end.as_str()),
      };
      match entry.names.iter().find(fits) {
        Some(HostPattern::Exact(name)) => Some(name.clone()),
        Some(HostPattern::Below(end)) => Some(format!("*{end}")),
        None => entry.any_name.then(|| "*".to_owned()),
      }
    }
    Host::Address(address) => {
      let mut networks = entry.networks.iter();
      let network = networks.find(|one| one.contains(*address))?;
      Some(network.to_string())
    }
  }
}

/// What the entries allow this client there.
///
/// # Errors
/// When there is none for it, or the client asks for an address that isn't on the internet.
pub fn find<'a>(
  entries: &'a [Allow],
  client: IpAddr,
  user: Option<&str>,
  destination: &Destination,
  udp: bool,
) -> Result<Allowed<'a>, Refusal> {
  let mut allowed = Allowed {
    entries: Vec::new(),
    listed_as: String::new(),
  };
  for entry in entries {
    let is_for_client =
      entry.clients.is_empty() || entry.clients.iter().any(|one| one.contains(client));
    let is_for_user =
      entry.users.is_empty() || user.is_some_and(|user| entry.users.iter().any(|one| one == user));
    let mut ports = entry.ports.iter();
    let has_port = ports.any(|(from, to)| (*from..=*to).contains(&destination.port));
    if !is_for_client || !is_for_user || !has_port || (udp && !entry.udp) {
      continue;
    }
    let Some(listed_as) = listed(entry, &destination.host) else {
      continue;
    };
    if allowed.entries.is_empty() {
      allowed.listed_as = listed_as;
    }
    allowed.entries.push(entry);
  }
  if allowed.entries.is_empty() {
    return Err(Refusal::NotAllowed);
  }
  match destination.host {
    Host::Address(address) if !allowed.may_reach(address) => Err(Refusal::Private),
    _ => Ok(allowed),
  }
}

#[cfg(test)]
mod tests {
  use limentin_config::Config;

  use super::*;

  const ENTRIES: &str = r#"
    [[forward_proxies.allow]]
    to = ["crates.io", "*.crates.io"]
    ports = [443]
    [[forward_proxies.allow]]
    to = "0.0.0.0/0"
    ports = ["1-1023"]
    [[forward_proxies.allow]]
    to = ["10.1.0.0/16", "db.internal"]
    ports = [5432]
    private = ["10.1.0.0/16"]
    [[forward_proxies.allow]]
    to = "*"
    ports = [8443]
    users = ["ann"]
    clients = ["10.9.0.0/16"]
    udp = true
  "#;

  fn entries() -> Vec<Allow> {
    let text = format!(
      "[[forward_proxies]]\nname = \"a\"\nlisten = \"127.0.0.1:1\"\npasswords = \"x\"\n\
       clients = [\"10.0.0.0/8\"]\n{ENTRIES}"
    );
    let config = Config::parse(&text).expect("a good config");
    let proxy = config.forward_proxies.into_iter().next();
    proxy.expect("a proxy").allow
  }

  fn ask(to: &str, client: &str, user: Option<&str>, udp: bool) -> Result<String, Refusal> {
    let to = Destination::read_authority(to).expect("a destination");
    let client = client.parse().expect("an address");
    let entries = entries();
    find(&entries, client, user, &to, udp).map(|allowed| allowed.listed_as)
  }

  #[test]
  fn only_what_is_listed_is_allowed() {
    let ask = |to: &str| ask(to, "10.0.0.1", None, false);
    assert_eq!(ask("crates.io:443").as_deref(), Ok("crates.io"));
    assert_eq!(ask("static.crates.io:443").as_deref(), Ok("*.crates.io"));
    for other in [
      "crates.io:80",
      "crates.io.evil.test:443",
      "evilcrates.io:443",
      "example.com:443",
      "[2606:4700::1]:443",
    ] {
      assert_eq!(ask(other), Err(Refusal::NotAllowed), "{other}");
    }
  }

  #[test]
  fn a_network_does_not_open_private_addresses() {
    let ask = |to: &str| ask(to, "10.0.0.1", None, false);
    assert_eq!(ask("1.1.1.1:53").as_deref(), Ok("0.0.0.0/0"));
    for other in ["127.0.0.1:22", "169.254.169.254:80", "[::ffff:10.0.0.1]:80"] {
      assert_eq!(ask(other), Err(Refusal::Private), "{other}");
    }
    assert_eq!(ask("10.1.2.3:5432").as_deref(), Ok("10.1.0.0/16"));
    assert_eq!(ask("10.2.2.3:5432"), Err(Refusal::NotAllowed));
  }

  #[test]
  fn a_name_leads_only_where_its_entry_allows() {
    let entries = entries();
    let client = "10.0.0.1".parse().expect("an address");
    let allowed = |to: &str| {
      let to = Destination::read_authority(to).expect("a destination");
      find(&entries, client, None, &to, false).expect("allowed")
    };
    let reach = |to: &str, address: &str| {
      let address = address.parse().expect("an address");
      allowed(to).may_reach(address)
    };
    assert!(reach("crates.io:443", "1.2.3.4"));
    assert!(!reach("crates.io:443", "10.1.0.1"));
    assert!(!reach("crates.io:443", "169.254.169.254"));
    assert!(reach("db.internal:5432", "10.1.0.1"));
    assert!(!reach("db.internal:5432", "10.2.0.1"));
  }

  #[test]
  fn an_entry_can_be_for_some_only() {
    let to = "example.com:8443";
    assert!(ask(to, "10.9.0.1", Some("ann"), false).is_ok());
    assert!(ask(to, "10.9.0.1", Some("ann"), true).is_ok());
    assert!(ask(to, "10.9.0.1", Some("bob"), false).is_err());
    assert!(ask(to, "10.9.0.1", None, false).is_err());
    assert!(ask(to, "10.8.0.1", Some("ann"), false).is_err());
    assert!(ask("crates.io:443", "10.9.0.1", Some("ann"), true).is_err());
  }
}
