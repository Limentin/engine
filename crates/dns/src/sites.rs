//! Which sites are up. The gateways of a site say so to all others, and one that is gone says
//! nothing any more.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use limentin_base::Name;
use limentin_config::Site;

use crate::counts::SiteStatus;

/// After the start, the others need a moment until they have said something.
const FIRST_WORD: Duration = Duration::from_secs(5);
/// Gateways repeat it every five seconds. Whoever doesn't may not reach us any more.
const LASTS: Duration = Duration::from_secs(16);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SiteState {
  Up,
  Down,
  /// Somebody switched it off in the config.
  Off,
  /// Nobody has said anything yet. It counts as up.
  Unknown,
}

impl SiteState {
  #[must_use]
  pub fn name(self) -> &'static str {
    match self {
      Self::Up => "up",
      Self::Down => "down",
      Self::Off => "off",
      Self::Unknown => "unknown",
    }
  }

  #[must_use]
  pub fn takes_clients(self) -> bool {
    matches!(self, Self::Up | Self::Unknown)
  }
}

/// What the other gateways say.
pub struct Sites {
  started: Instant,
  told: Mutex<Told>,
}

#[derive(Default)]
struct Told {
  /// The last word of each gateway that has ever said something.
  by: HashMap<String, Word>,
  here: Vec<Name>,
  /// What this gateway told all others last.
  last: Vec<(String, bool)>,
}

struct Word {
  at: Instant,
  /// Those that the gateway speaks for, and whether each is up.
  sites: HashMap<String, bool>,
}

impl Default for Sites {
  fn default() -> Self {
    Self {
      started: Instant::now(),
      told: Mutex::default(),
    }
  }
}

impl Sites {
  fn told(&self) -> MutexGuard<'_, Told> {
    self.told.lock().unwrap_or_else(PoisonError::into_inner)
  }

  pub fn hear(&self, gateway: &str, sites: Vec<(String, bool)>) {
    let word = Word {
      at: Instant::now(),
      sites: sites.into_iter().collect(),
    };
    self.told().by.insert(gateway.to_owned(), word);
  }

  /// Which gateways are here now. What the others said doesn't count until they come back.
  pub fn are_here(&self, gateways: &[Name]) {
    let mut told = self.told();
    if told.here != gateways {
      told.here = gateways.to_vec();
    }
  }

  /// `me` is this gateway, if it works with others, and `works` says whether it has a server in
  /// all of these pools.
  pub fn state(
    &self,
    site: &Site,
    me: Option<&Name>,
    works: impl Fn(&[Name]) -> bool,
    now: Instant,
  ) -> SiteState {
    if !site.enabled {
      return SiteState::Off;
    }
    let up = |is: bool| if is { SiteState::Up } else { SiteState::Down };
    if site.gateways.is_empty() {
      return up(works(&site.pools));
    }
    let speaks = |gateway: &Name| Some(gateway) == me;
    if site.gateways.iter().any(speaks) && works(&site.pools) {
      return SiteState::Up;
    }
    let told = self.told();
    let mut others = site.gateways.iter().filter(|gateway| !speaks(gateway));
    let says = |gateway: &Name| {
      let word = told.by.get(gateway.as_str())?;
      let counts = told.here.contains(gateway) && now.saturating_duration_since(word.at) < LASTS;
      let is_up = word.sites.get(site.name.as_str()).copied();
      is_up.filter(|_| counts)
    };
    if others.clone().any(|gateway| says(gateway) == Some(true)) {
      return SiteState::Up;
    }
    let is_new = now.saturating_duration_since(self.started) < FIRST_WORD;
    if is_new && others.any(|gateway| !told.by.contains_key(gateway.as_str())) {
      return SiteState::Unknown;
    }
    SiteState::Down
  }

  /// What this gateway has to tell the others about the sites that it speaks for: all of it when
  /// something changed or when they need `everything`, and otherwise nothing.
  pub fn news(
    &self,
    sites: &[Site],
    me: &Name,
    works: impl Fn(&[Name]) -> bool,
    everything: bool,
  ) -> Option<Vec<(String, bool)>> {
    let own = sites.iter().filter(|site| site.gateways.contains(me));
    let own: Vec<_> = own
      .map(|site| (site.name.to_string(), works(&site.pools)))
      .collect();
    let mut told = self.told();
    if everything {
      // Only the one who asked gets this, so it doesn't count as told to all.
      return Some(own);
    }
    if told.last == own {
      return None;
    }
    told.last.clone_from(&own);
    Some(own)
  }
}

/// For people who look at the gateway.
pub fn status(site: &Site, state: SiteState) -> SiteStatus {
  let addresses: Vec<IpAddr> = site.addresses.clone();
  SiteStatus {
    name: site.name.to_string(),
    state: state.name(),
    addresses,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn name(text: &str) -> Name {
    Name::try_from(text).expect("a name")
  }

  fn site(gateways: &[&str]) -> Site {
    Site {
      name: name("paris"),
      addresses: Vec::new(),
      pools: vec![name("web")],
      gateways: gateways.iter().map(|gateway| name(gateway)).collect(),
      enabled: true,
    }
  }

  #[test]
  fn a_site_is_up_while_one_of_its_gateways_says_so() {
    let sites = Sites::default();
    let paris = site(&["paris-1", "paris-2"]);
    let me = name("london-1");
    let late = Instant::now() + FIRST_WORD;
    let state = |now| sites.state(&paris, Some(&me), |_| false, now);
    assert_eq!(state(Instant::now()), SiteState::Unknown);
    assert_eq!(state(late), SiteState::Down, "nobody came");
    sites.are_here(&[name("paris-1"), name("paris-2")]);
    let say = |gateway, is_up| sites.hear(gateway, vec![("paris".to_owned(), is_up)]);
    say("paris-1", true);
    assert_eq!(state(late), SiteState::Up);
    say("paris-1", false);
    assert_eq!(state(late), SiteState::Down);
    assert_eq!(
      state(Instant::now()),
      SiteState::Unknown,
      "the other may know"
    );
    say("paris-2", true);
    assert_eq!(state(late), SiteState::Up);
    assert_eq!(
      state(Instant::now() + LASTS),
      SiteState::Down,
      "too long ago"
    );
    sites.are_here(&[name("paris-1")]);
    assert_eq!(state(Instant::now()), SiteState::Down, "both have spoken");
    sites.are_here(&[name("paris-1"), name("paris-2")]);
    assert_eq!(state(late), SiteState::Up, "it is back");
  }

  #[test]
  fn a_gateway_speaks_for_its_own_site_and_looks_itself_when_nobody_does() {
    let sites = Sites::default();
    let me = name("paris-1");
    let late = Instant::now() + FIRST_WORD;
    for (gateways, works, state) in [
      (vec!["paris-1"], true, SiteState::Up),
      (vec!["paris-1"], false, SiteState::Down),
      (vec![], true, SiteState::Up),
      (vec![], false, SiteState::Down),
    ] {
      let paris = site(&gateways);
      assert_eq!(sites.state(&paris, Some(&me), |_| works, late), state);
      let own = sites.news(&[paris], &me, |_| works, true);
      let own = own.expect("everything");
      assert_eq!(own.len(), gateways.len());
      assert!(own.iter().all(|(_, is_up)| *is_up == works));
    }
    let off = Site {
      enabled: false,
      ..site(&[])
    };
    assert_eq!(sites.state(&off, None, |_| true, late), SiteState::Off);
  }

  #[test]
  fn the_others_hear_of_a_site_when_something_changes() {
    let (sites, me, paris) = (Sites::default(), name("paris-1"), [site(&["paris-1"])]);
    let news = |works, everything| sites.news(&paris, &me, |_| works, everything);
    let is = |up| Some(vec![("paris".to_owned(), up)]);
    assert_eq!(news(true, true), is(true), "for one who has just come");
    assert_eq!(news(true, false), is(true), "the first word to all");
    assert_eq!(news(true, false), None);
    assert_eq!(news(false, false), is(false));
    assert_eq!(news(false, false), None);
    assert_eq!(news(false, true), is(false));
  }
}
