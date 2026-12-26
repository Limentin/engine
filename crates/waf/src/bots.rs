//! Which clients are programs, and which of those are welcome.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use limentin_config::{Challenge, Network};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// A riddle is solved within seconds, but somebody may leave the tab open.
const PAGE: &str = include_str!("challenge.html");
/// The most networks of one file.
const MOST_NETWORKS: usize = 100_000;

pub struct Bots {
  config: limentin_config::Bots,
  /// By the place of the bot in the config.
  networks: Vec<Vec<Network>>,
  key: [u8; 32],
}

/// Who a client is, as far as anybody can tell.
#[derive(Debug, Eq, PartialEq)]
pub enum Visitor<'a> {
  /// A bot that is welcome, from where its owner says.
  Known(&'a str),
  /// It has the name of such a bot, but comes from somewhere else.
  Pretends(&'a str),
  /// Nothing is against it.
  Passed,
  /// It has to solve a riddle first.
  Unproven,
}

impl Bots {
  /// `key` makes riddles that only this gateway can have made.
  ///
  /// # Errors
  /// When a list of networks can't be read.
  pub fn load(config: &limentin_config::Bots, key: [u8; 32]) -> Result<Self, String> {
    let mut networks = Vec::new();
    for bot in &config.known {
      let mut all = bot.networks.clone();
      for file in &bot.files {
        all.extend(read(file).map_err(|error| format!("{}: {error}", file.display()))?);
      }
      networks.push(all);
    }
    Ok(Self {
      config: config.clone(),
      networks,
      key,
    })
  }

  pub fn is_of(&self, config: &limentin_config::Bots) -> bool {
    self.config == *config
  }

  #[must_use]
  pub fn challenge(&self) -> Option<&Challenge> {
    self.config.challenge.as_ref()
  }

  /// `cookie` is the value of the one that the challenge names.
  #[must_use]
  pub fn look(
    &self,
    agent: &str,
    client: IpAddr,
    cookie: Option<&str>,
    now: SystemTime,
  ) -> Visitor<'_> {
    let agent = agent.to_ascii_lowercase();
    let mut pretends = None;
    for (bot, networks) in self.config.known.iter().zip(&self.networks) {
      if agent.contains(&bot.agent) {
        if networks.iter().any(|network| network.contains(client)) {
          return Visitor::Known(&bot.name);
        }
        pretends = Some(bot.name.as_str());
      }
    }
    if let Some(name) = pretends {
      return Visitor::Pretends(name);
    }
    match &self.config.challenge {
      None => Visitor::Passed,
      Some(challenge) => {
        let is_solved = cookie.is_some_and(|cookie| self.is_solved(challenge, cookie, client, now));
        if is_solved {
          Visitor::Passed
        } else {
          Visitor::Unproven
        }
      }
    }
  }

  /// The text of a riddle. It is only good for one client and until some time, so that nobody can
  /// solve it for others, or ahead of time.
  fn riddle(&self, client: IpAddr, until: u64) -> Option<String> {
    // A client often has all of an IPv6 network, and uses another address of it every day.
    let client = match client {
      IpAddr::V4(address) => u128::from(address.to_bits()),
      IpAddr::V6(address) => address.to_bits() >> 64 << 64,
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).ok()?;
    mac.update(self.config.name.as_str().as_bytes());
    mac.update(&client.to_be_bytes());
    mac.update(&until.to_be_bytes());
    let bytes = mac.finalize().into_bytes();
    let mut text = String::new();
    for byte in bytes.iter().take(16) {
      let _ = write!(text, "{byte:02x}");
    }
    Some(text)
  }

  fn is_solved(
    &self,
    challenge: &Challenge,
    cookie: &str,
    client: IpAddr,
    now: SystemTime,
  ) -> bool {
    let Some((until, number)) = cookie.split_once('.') else {
      return false;
    };
    let (Ok(until), Ok(number)) = (until.parse::<u64>(), number.parse::<u64>()) else {
      return false;
    };
    let now = seconds(now);
    if until < now || until > now + challenge.lifetime.as_secs() {
      return false;
    }
    let riddle = self.riddle(client, until);
    riddle.is_some_and(|riddle| zeros(&riddle, number) >= challenge.work_bits)
  }

  /// A page that solves the riddle and then loads what the client wanted.
  #[must_use]
  pub fn page(&self, client: IpAddr, now: SystemTime, is_https: bool) -> Option<String> {
    let challenge = self.config.challenge.as_ref()?;
    let until = seconds(now) + challenge.lifetime.as_secs();
    let page = PAGE
      .replace("{riddle}", &self.riddle(client, until)?)
      .replace("{until}", &until.to_string())
      .replace("{bits}", &challenge.work_bits.to_string())
      .replace("{cookie}", &challenge.cookie)
      .replace("{seconds}", &challenge.lifetime.as_secs().to_string())
      .replace("{secure}", if is_https { "; Secure" } else { "" });
    Some(page)
  }
}

fn seconds(now: SystemTime) -> u64 {
  now
    .duration_since(UNIX_EPOCH)
    .unwrap_or(Duration::ZERO)
    .as_secs()
}

/// How many bits at the start of the hash are 0. The page does the same.
fn zeros(riddle: &str, number: u64) -> u32 {
  let hash = Sha256::digest(format!("{riddle}:{number}"));
  let first = hash
    .first_chunk::<4>()
    .map_or(u32::MAX, |four| u32::from_be_bytes(*four));
  first.leading_zeros()
}

/// JSON as Google publishes it, or a line for each network.
fn read(file: &Path) -> Result<Vec<Network>, String> {
  let text = std::fs::read_to_string(file).map_err(|error| error.to_string())?;
  let mut networks = Vec::new();
  if text.trim_start().starts_with(['{', '[']) {
    let value: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
    collect(&value, &mut networks);
  } else {
    for line in text.lines() {
      let line = line.split('#').next().unwrap_or_default().trim();
      if !line.is_empty() {
        let network = Network::parse(line).ok_or_else(|| format!("{line:?} is no network"))?;
        networks.push(network);
      }
    }
  }
  match networks.len() {
    0 => Err("there is no network in it".to_owned()),
    1..=MOST_NETWORKS => Ok(networks),
    _ => Err(format!("it has more than {MOST_NETWORKS} networks")),
  }
}

/// All texts in it that are networks, whatever their names are.
fn collect(value: &Value, networks: &mut Vec<Network>) {
  match value {
    Value::String(text) if text.contains(['.', ':']) => networks.extend(Network::parse(text)),
    Value::Array(all) => all.iter().for_each(|one| collect(one, networks)),
    Value::Object(all) => all.values().for_each(|one| collect(one, networks)),
    _ => {}
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const DAY: u64 = 24 * 3600;

  fn bots(networks: &str) -> Bots {
    let config = limentin_config::Config::parse(&format!(
      "[[virtual_servers]]\nname = \"a\"\nlisten = \"127.0.0.1:18080\"\nroutes = [{{ path = \"/\", \
       pool = \"p\" }}]\n[[pools]]\nname = \"p\"\nservers = [\"127.0.0.1:1\"]\n[[bots]]\nname = \
       \"b\"\nwork_bits = 8\nknown = [{{ name = \"google\", agent = \"Googlebot\", {networks} }}]"
    ));
    let config = config.expect("a config");
    Bots::load(config.bots.first().expect("bots"), [7; 32]).expect("the lists")
  }

  fn solve(bots: &Bots, client: IpAddr, until: u64) -> String {
    let riddle = bots.riddle(client, until).expect("a riddle");
    let number = (0..).find(|number| zeros(&riddle, *number) >= 8);
    format!("{until}.{}", number.expect("a solution"))
  }

  #[test]
  fn a_known_bot_has_to_come_from_its_own_networks() {
    let bots = bots("networks = [\"192.0.2.0/24\"]");
    let look = |agent: &str, client: [u8; 4]| bots.look(agent, client.into(), None, UNIX_EPOCH);
    let agent = "Mozilla/5.0 (compatible; Googlebot/2.1)";
    assert_eq!(look(agent, [192, 0, 2, 7]), Visitor::Known("google"));
    assert_eq!(look(agent, [198, 51, 100, 7]), Visitor::Pretends("google"));
    assert_eq!(look("curl/8", [192, 0, 2, 7]), Visitor::Unproven);
  }

  #[test]
  fn a_solution_is_good_for_one_client_and_some_time() {
    let bots = bots("networks = [\"192.0.2.0/24\"]");
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let until = 1_800_000_000 + DAY;
    let client = IpAddr::from([198, 51, 100, 7]);
    let cookie = solve(&bots, client, until);
    let look = |cookie: &str, client, now| bots.look("curl/8", client, Some(cookie), now);
    assert_eq!(look(&cookie, client, now), Visitor::Passed);
    let other = IpAddr::from([198, 51, 100, 8]);
    assert_eq!(look(&cookie, other, now), Visitor::Unproven);
    let later = now + Duration::from_secs(DAY + 1);
    assert_eq!(look(&cookie, client, later), Visitor::Unproven);
    // Nobody can make one that is good for ever, not even with the work done.
    let for_ever = solve(&bots, client, until + 1);
    assert_eq!(look(&for_ever, client, now), Visitor::Unproven);
    for cookie in [
      "",
      ".",
      "1.2.3",
      "x.y",
      &format!("{until}.x"),
      &format!("{until}."),
    ] {
      assert_eq!(look(cookie, client, now), Visitor::Unproven, "{cookie}");
    }
  }

  #[test]
  fn all_addresses_of_an_ipv6_network_are_one_client() {
    let bots = bots("networks = [\"192.0.2.0/24\"]");
    let riddle = |client: &str| bots.riddle(client.parse().expect("an address"), 5);
    assert_eq!(riddle("2001:db8::1"), riddle("2001:db8::ffff:2"));
    assert_ne!(riddle("2001:db8::1"), riddle("2001:db8:0:1::1"));
  }

  #[test]
  fn reads_the_lists_of_the_owners() {
    let folder = tempfile::tempdir().expect("a folder");
    let file = folder.path().join("google.json");
    let text = "{\"creationTime\": \"2026-12-01T00:00:00\", \"prefixes\": [{\"ipv6Prefix\": \
                \"2001:4860:4801:10::/64\"}, {\"ipv4Prefix\": \"66.249.64.0/27\"}]}";
    std::fs::write(&file, text).expect("a file");
    assert_eq!(read(&file).map(|all| all.len()), Ok(2));
    std::fs::write(&file, "192.0.2.0/24 # an office\n\n2001:db8::/32\n").expect("a file");
    assert_eq!(read(&file).map(|all| all.len()), Ok(2));
    for wrong in ["", "{}", "{", "192.0.2.0/99"] {
      std::fs::write(&file, wrong).expect("a file");
      assert!(read(&file).is_err(), "{wrong}");
    }
  }

  #[test]
  fn the_page_has_all_that_it_needs() {
    let bots = bots("networks = [\"192.0.2.0/24\"]");
    let client = IpAddr::from([198, 51, 100, 7]);
    let page = bots.page(client, UNIX_EPOCH, true).expect("a page");
    let riddle = bots.riddle(client, DAY).expect("a riddle");
    assert!(page.contains(&riddle) && page.contains("; Secure"));
    for name in [
      "{riddle}",
      "{until}",
      "{bits}",
      "{cookie}",
      "{seconds}",
      "{secure}",
    ] {
      assert!(!page.contains(name), "{name}");
    }
  }
}
