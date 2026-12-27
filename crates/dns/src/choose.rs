//! Which site a client is sent to.

use std::cmp::Reverse;
use std::net::IpAddr;

use domain::base::Name as DnsName;
use domain::base::rdata::ComposeRecordData;
use domain::dep::octseq::ShortBuf;
use domain::rdata::Https;
use domain::rdata::svcb::SvcParams;
use limentin_base::Name;
use limentin_config::{Condition, DnsSite, Site};

/// A name that leads to one of several sites.
#[derive(Clone, Debug)]
pub struct Choice {
  pub config: limentin_config::DnsName,
  /// For each of its sites, in the same order.
  places: Vec<Vec<IpAddr>>,
}

/// What is known about a client and the sites at the moment.
pub struct Now<'a> {
  /// Whether a site can take clients.
  pub is_up: &'a dyn Fn(&Name) -> bool,
  pub holds: &'a dyn Fn(&Condition) -> bool,
  /// The client, or the resolver that asks for it.
  pub client: IpAddr,
  /// Seconds since 1970.
  pub time: u64,
}

impl Choice {
  pub fn new(config: &limentin_config::DnsName, sites: &[Site]) -> Self {
    let places = config.sites.iter().map(|one| {
      let mut sites = sites.iter();
      let site = sites.find(|site| site.name == one.site);
      site.map(|site| site.addresses.clone()).unwrap_or_default()
    });
    Self {
      places: places.collect(),
      config: config.clone(),
    }
  }

  /// The addresses of the sites for this client. Every gateway that knows the same says the same,
  /// and so do the questions for IPv4, IPv6 and HTTPS that a browser asks one after the other.
  pub fn addresses(&self, now: &Now<'_>) -> Vec<IpAddr> {
    let chosen = self.pick(now).into_iter();
    let places = chosen.filter_map(|number| self.places.get(number));
    places.flatten().copied().collect()
  }

  fn pick(&self, now: &Now<'_>) -> Vec<usize> {
    let sites = &self.config.sites;
    let up: Vec<bool> = sites.iter().map(|one| (now.is_up)(&one.site)).collect();
    // Without any that is up, an old address is still a better answer than none.
    let is_any_up = up.contains(&true);
    let rank = |one: &DnsSite| {
      let place = match &one.when {
        Some(when) if (now.holds)(when) => 0,
        None => 1,
        Some(_) => 2,
      };
      (place, one.group)
    };
    let usable = sites.iter().zip(up).enumerate();
    let usable = usable.filter(|(_, (_, up))| *up || !is_any_up);
    let ranked: Vec<_> = usable
      .map(|(number, (one, _))| (rank(one), number, one))
      .collect();
    let Some(best) = ranked.iter().map(|(rank, ..)| *rank).min() else {
      return Vec::new();
    };
    let slot = match self.config.stay {
      true => 0,
      // The answer may change when others have forgotten the last one.
      false => now.time / u64::from(self.config.seconds.max(1)),
    };
    let mut best: Vec<_> = ranked
      .into_iter()
      .filter(|(rank, ..)| *rank == best)
      .map(|(_, number, one)| (Reverse(self.score(one, now.client, slot)), number))
      .collect();
    best.sort_unstable();
    let mut chosen: Vec<usize> = Vec::new();
    for (_, number) in best {
      // A site may be there twice, with different conditions.
      let site = |number: &usize| sites.get(*number).map(|one| &one.site);
      if !chosen.iter().any(|other| site(other) == site(&number)) {
        chosen.push(number);
      }
    }
    chosen.truncate(self.config.answers);
    chosen
  }

  /// Weighted rendezvous hashing: a site gets clients in proportion to its weight, and when one
  /// goes, only its own clients go elsewhere.
  fn score(&self, one: &DnsSite, client: IpAddr, slot: u64) -> u64 {
    let name = self.config.name.bytes().chain([0]);
    let site = one.site.as_str().bytes().chain([0]);
    let bytes = name.chain(site).chain(slot.to_be_bytes());
    let hash = hash(bytes.chain(network(client)));
    // Of all sites, the one with the largest `u ^ (1 / weight)` wins, for a random `u` below 1.
    #[expect(clippy::cast_precision_loss, reason = "its upper bits are enough")]
    let random = (hash as f64 + 1.0) / (u64::MAX as f64 + 2.0);
    let score = -f64::from(one.weight) / random.ln().min(-f64::MIN_POSITIVE);
    score.to_bits()
  }

  /// Says what the sites speak and where they are, so that a browser can start with HTTP/3.
  pub fn https(&self, addresses: &[IpAddr]) -> Option<Vec<u8>> {
    if self.config.https.is_empty() {
      return None;
    }
    let speaks: Vec<&[u8]> = self.config.https.iter().map(String::as_bytes).collect();
    let v4 = addresses.iter().filter_map(|address| match address {
      IpAddr::V4(address) => Some(*address),
      IpAddr::V6(_) => None,
    });
    let v6 = addresses.iter().filter_map(|address| match address {
      IpAddr::V6(address) => Some(*address),
      IpAddr::V4(_) => None,
    });
    let (v4, v6): (Vec<_>, Vec<_>) = (v4.collect(), v6.collect());
    let params = SvcParams::<Vec<u8>>::from_values(|values| {
      let short = |_| ShortBuf;
      values.alpn(&speaks).map_err(|_| ShortBuf)?;
      if !v4.is_empty() {
        values.ipv4hint(v4).map_err(short)?;
      }
      if !v6.is_empty() {
        values.ipv6hint(v6).map_err(short)?;
      }
      Ok(())
    });
    let mut data = Vec::new();
    let https = Https::new(1, DnsName::root_vec(), params.ok()?).ok()?;
    https.compose_rdata(&mut data).ok()?;
    Some(data)
  }
}

/// Clients of one network get the same answer, because a resolver may only tell that much.
fn network(client: IpAddr) -> impl Iterator<Item = u8> {
  let (bytes, used) = match client.to_canonical() {
    IpAddr::V4(address) => (address.octets().to_vec(), 3),
    IpAddr::V6(address) => (address.octets().to_vec(), 7),
  };
  bytes.into_iter().take(used)
}

/// FNV-1a, which every version of the gateway does in the same way.
fn hash(bytes: impl Iterator<Item = u8>) -> u64 {
  let hash = bytes.fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
    (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
  });
  // Its high bits say little about the last bytes.
  let hash = (hash ^ (hash >> 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
  let hash = (hash ^ (hash >> 29)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
  hash ^ (hash >> 32)
}

#[cfg(test)]
mod tests {
  use std::collections::HashMap;

  use limentin_config::Config;

  use super::*;

  fn choice(sites: &str, more: &str) -> Choice {
    let text = format!(
      r#"
      [[dns]]
      name = "public"
      listen = "127.0.0.1:53"
      [[dns_zones]]
      name = "example.com"
      name_servers = ["ns1.example.com"]
      names = [{{ name = "www", sites = [{sites}] {more} }}]
      [[sites]]
      name = "paris"
      addresses = ["10.0.0.1"]
      [[sites]]
      name = "london"
      addresses = ["10.0.0.2"]
      [[sites]]
      name = "spare"
      addresses = ["10.0.0.3"]
      "#
    );
    let config = Config::parse(&text).unwrap_or_else(|error| panic!("{error}"));
    let name = config.dns_zones.first().and_then(|zone| zone.names.first());
    Choice::new(name.expect("one"), &config.sites)
  }

  /// The last parts of the addresses, which are the numbers of the sites.
  fn ask(choice: &Choice, down: &[&str], place: &str, client: u32, time: u64) -> Vec<u8> {
    let now = Now {
      is_up: &|site| !down.contains(&site.as_str()),
      holds: &|when| when.text().contains(place),
      client: IpAddr::from((client << 8).to_be_bytes()),
      time,
    };
    let all = choice.addresses(&now).into_iter();
    let last = all.filter_map(|address| address.to_string().pop());
    last
      .filter_map(|digit| digit.to_string().parse().ok())
      .collect()
  }

  fn count(choice: &Choice, down: &[&str], place: &str) -> HashMap<u8, usize> {
    let mut counts = HashMap::new();
    for client in 0..10_000 {
      for site in ask(choice, down, place, client, 0) {
        *counts.entry(site).or_default() += 1;
      }
    }
    counts
  }

  #[test]
  fn sites_get_clients_by_their_weight() {
    let choice = choice(
      r#"{ site = "paris", weight = 3 }, "london", { site = "spare", group = 1 }"#,
      "",
    );
    let counts = count(&choice, &[], "");
    let paris = counts.get(&1).copied().unwrap_or_default();
    assert!((7300..7700).contains(&paris), "{counts:?}");
    assert_eq!(counts.get(&3), None, "it waits until it is needed");
    assert_eq!(count(&choice, &["paris"], ""), HashMap::from([(2, 10_000)]));
    let both = ["paris", "london"];
    assert_eq!(count(&choice, &both, ""), HashMap::from([(3, 10_000)]));
    let none = count(&choice, &["paris", "london", "spare"], "");
    assert_eq!(
      none, counts,
      "all are down, so one of them is as good as any"
    );
  }

  #[test]
  fn who_is_near_goes_to_the_near_site() {
    let choice = choice(
      r#"
        { site = "paris", when = "table.place == 'eu'" },
        { site = "london", when = "table.place == 'uk'" },
        "spare",
      "#,
      "",
    );
    // Without the table, the config would be refused. This one isn't about tables.
    assert_eq!(count(&choice, &[], "eu"), HashMap::from([(1, 10_000)]));
    assert_eq!(count(&choice, &[], "uk"), HashMap::from([(2, 10_000)]));
    assert_eq!(count(&choice, &[], "asia"), HashMap::from([(3, 10_000)]));
    assert_eq!(
      count(&choice, &["paris"], "eu"),
      HashMap::from([(3, 10_000)])
    );
    let far = count(&choice, &["paris", "spare"], "eu");
    assert_eq!(
      far,
      HashMap::from([(2, 10_000)]),
      "far away is better than nothing"
    );
  }

  #[test]
  fn only_the_clients_of_a_lost_site_move() {
    let choice = choice(r#""paris", "london", "spare""#, ", stay = true");
    let (mut moved, mut stayed) = (0, 0);
    for client in 0..3000 {
      let before = ask(&choice, &[], "", client, 0);
      assert_eq!(before, ask(&choice, &[], "", client, 1_000_000), "it stays");
      let after = ask(&choice, &["london"], "", client, 0);
      if before == [2] {
        moved += 1;
        assert_ne!(after, [2]);
      } else {
        stayed += 1;
        assert_eq!(before, after);
      }
    }
    assert!(moved > 900 && stayed > 1800, "{moved} {stayed}");
  }

  #[test]
  fn an_answer_changes_only_with_its_time_and_can_have_several_sites() {
    let choice = choice(
      r#""paris", "london", "spare""#,
      ", seconds = 30, answers = 2",
    );
    let mut different = 0;
    for client in 0..1000 {
      let first = ask(&choice, &[], "", client, 60);
      assert_eq!(first.len(), 2);
      assert_ne!(first.first(), first.last());
      assert_eq!(first, ask(&choice, &[], "", client, 89));
      different += usize::from(first != ask(&choice, &[], "", client, 90));
    }
    assert!(different > 700, "{different}");
    assert_eq!(ask(&choice, &["london", "spare"], "", 7, 0), [1]);
  }

  #[test]
  fn a_site_is_named_once_even_if_it_is_there_twice() {
    let choice = choice(
      r#"{ site = "paris", when = "client == '10.0.0.1'" }, "london",
         { site = "paris", when = "client == '10.0.0.2'" }"#,
      ", answers = 3",
    );
    for time in 0..100 {
      assert_eq!(ask(&choice, &[], "client", 1, time), [1]);
    }
  }
}
