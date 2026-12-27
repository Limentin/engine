//! Which of the shared addresses this gateway has, from what the others say about theirs.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

use limentin_address::{Claim, Keeper, has_it};
use limentin_base::{Level, Name};
use limentin_config::Members;

use crate::{Open, lock, now};

#[derive(Default)]
pub struct Addresses {
  /// Since when, in milliseconds since 1970.
  mine: Mutex<BTreeMap<IpAddr, u64>>,
  others: Mutex<HashMap<Name, Vec<(IpAddr, u64)>>>,
  /// Those that are away for a moment, with what they have.
  away: Mutex<HashMap<Name, Instant>>,
  keeper: Mutex<Option<Keeper>>,
}

impl Addresses {
  pub fn mine(&self) -> Vec<(IpAddr, u64)> {
    let mine = lock(&self.mine);
    mine
      .iter()
      .map(|(address, since)| (*address, *since))
      .collect()
  }

  /// The process before had these.
  pub fn inherit(&self, all: Vec<(IpAddr, u64)>) {
    lock(&self.mine).extend(all);
  }

  pub fn hear(&self, from: &Name, all: Vec<(IpAddr, u64)>) {
    lock(&self.others).insert(from.clone(), all);
  }

  pub fn wait_for(&self, who: &Name, until: Instant) {
    lock(&self.away).insert(who.clone(), until);
  }

  /// The next process goes on with them.
  pub fn leave(&self) {
    let keeper = lock(&self.keeper).take();
    if let Some(keeper) = keeper {
      keeper.leave();
    }
  }

  pub fn give_back(&self) {
    lock(&self.mine).clear();
    lock(&self.keeper).take();
  }

  /// The others who are here, or were a moment ago and said that they come back.
  pub fn present(&self, open: &Open) -> Vec<Name> {
    let mut here = open.cluster.here();
    let mut away = lock(&self.away);
    let now = Instant::now();
    away.retain(|name, until| *until > now && !here.contains(name));
    here.extend(away.keys().cloned());
    here
  }

  /// Takes and gives back what it has to. `true` when something changed.
  pub fn look(&self, open: &Open) -> bool {
    let wanted = &open.config.addresses;
    if wanted.is_empty() {
      if lock(&self.keeper).is_some() {
        self.give_back();
        return true;
      }
      return false;
    }
    let me = open.cluster.name();
    let mut here = self.present(open);
    here.push(me.clone());
    let all: Vec<&Name> = match &open.config.members {
      Members::Listed(all) => {
        let all = all.iter().map(|(name, _)| name);
        all.filter(|name| here.contains(name)).collect()
      }
      Members::Dns(_) => {
        here.sort_unstable_by(|one, other| one.as_str().cmp(other.as_str()));
        here.iter().collect()
      }
    };
    let is_complete = match &open.config.members {
      Members::Listed(members) => all.len() == members.len(),
      Members::Dns(_) => false,
    };
    let mut mine = lock(&self.mine);
    let before = mine.clone();
    // Whoever has just started doesn't know yet who has what.
    let knows_enough = is_complete || open.since.elapsed() >= open.config.silence;
    let others = lock(&self.others);
    for one in wanted {
      let claims = others.iter().flat_map(|(name, has)| {
        let of_this = has.iter().filter(|(address, _)| *address == one.address);
        of_this.map(move |(_, since)| Claim {
          name,
          since: *since,
        })
      });
      let own = mine.get(&one.address).copied();
      let own = own.map(|since| Claim { name: me, since });
      let claims: Vec<_> = claims.chain(own).collect();
      let may = |name: &Name| one.gateways.is_empty() || one.gateways.contains(name);
      let able: Vec<&Name> = all.iter().copied().filter(|name| may(name)).collect();
      let has = may(me) && has_it(me, one.first.as_ref(), &able, &claims);
      if !has {
        mine.remove(&one.address);
      } else if own.is_none() && knows_enough {
        mine.insert(one.address, now());
      }
    }
    mine.retain(|address, _| wanted.iter().any(|one| one.address == *address));
    let mut keeper = lock(&self.keeper);
    if keeper.is_none() {
      match Keeper::new() {
        Ok(new) => *keeper = Some(new),
        Err(error) => Level::Error.log(&format!("shared addresses: {error}")),
      }
    } else if *mine == before {
      return false;
    }
    if let Some(keeper) = keeper.as_ref() {
      let has = wanted.iter().filter(|one| mine.contains_key(&one.address));
      keeper.has(has.cloned().collect());
    }
    true
  }
}
