//! DNS without its network: what a question asks, what our own zones say, which site a client is
//! sent to, and answers of other servers that are kept.

mod answer;
mod cache;
mod choose;
mod counts;
mod question;
mod same;
mod sites;
mod zone;

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use domain::base::Rtype;
pub use domain::base::iana::Rcode as Code;
use domain::base::iana::Rcode;
use limentin_base::{Name, Part};
use limentin_config::{Config, DnsAnswer, DnsCode};

pub use answer::{
  Finish, Reply, ask, finish, is_cut, lifetime, only, read_answer, records_of, wrong_version,
};
pub use cache::{Asking, Cache, Kept, Key, Look, Outcome, Waiting};
pub use choose::Now;
pub use counts::{Counts, DnsStatus, From, SiteStatus};
pub use question::{Asked, Unread};
pub use sites::{SiteState, Sites, status as status_of_site};

use answer::Line;
use same::SameAnswers;
use zone::{Zone, parent};

/// How long others keep what a rule answers.
const OF_RULE: u32 = 60;

/// All entries of `[[dns]]`.
pub struct Servers {
  all: HashMap<Name, Arc<Server>>,
  zones: Part<Zones, ()>,
}

type Zones = HashMap<Vec<u8>, Arc<Zone>>;

/// One entry of `[[dns]]`.
pub struct Server {
  pub config: limentin_config::Dns,
  zones: Zones,
  pub cache: Arc<Cache>,
  same: Arc<SameAnswers>,
  pub counts: Arc<Counts>,
}

impl Servers {
  /// Caches and numbers of those from before go on.
  ///
  /// # Errors
  /// When a zone is wrong or its file can't be read.
  pub fn load(config: &Config, before: Option<&Self>) -> Result<Self, String> {
    let files: Vec<PathBuf> = config
      .dns_zones
      .iter()
      .filter_map(|zone| zone.file.clone())
      .collect();
    let zones = Part::load(
      None,
      |_| false,
      &files,
      |_| {
        let zones = config.dns_zones.iter().map(|zone| {
          let zone = Zone::load(zone, &config.sites)?;
          Ok((zone.name.clone(), Arc::new(zone)))
        });
        zones.collect::<Result<Zones, String>>()
      },
    )?;
    let all = config.dns.iter().map(|dns| {
      let known = before.and_then(|before| before.all.get(&dns.name));
      let cache = known.map(|known| &known.cache);
      let cache = cache.filter(|cache| cache.config == dns.cache);
      let of_dns = zones.it.iter().filter(|(_, zone)| {
        let name = question::text_of(&zone.name);
        dns.zones.contains(&name)
      });
      let server = Server {
        zones: of_dns
          .map(|(name, zone)| (name.clone(), Arc::clone(zone)))
          .collect(),
        cache: cache.map_or_else(|| Arc::new(Cache::new(dns.cache)), Arc::clone),
        same: known
          .map(|known| Arc::clone(&known.same))
          .unwrap_or_default(),
        counts: known
          .map(|known| Arc::clone(&known.counts))
          .unwrap_or_default(),
        config: dns.clone(),
      };
      (dns.name.clone(), Arc::new(server))
    });
    Ok(Self {
      all: all.collect(),
      zones,
    })
  }

  pub fn get(&self, name: &Name) -> Option<&Arc<Server>> {
    self.all.get(name)
  }

  #[must_use]
  pub fn have_new_files(&self) -> bool {
    self.zones.has_new_files()
  }

  /// In the order of the names.
  #[must_use]
  pub fn status(&self) -> Vec<DnsStatus> {
    let mut all: Vec<_> = self.all.values().map(|one| one.status()).collect();
    all.sort_unstable_by(|one, other| one.name.cmp(&other.name));
    all
  }
}

/// Whether the records in a config make sense. Those in files are another matter: `limentin check`
/// may run where these aren't.
///
/// # Errors
/// When a zone is wrong.
pub fn check(config: &Config) -> Result<(), String> {
  let mut zones = config.dns_zones.iter().filter(|zone| zone.file.is_none());
  zones.try_for_each(|zone| Zone::load(zone, &config.sites).map(drop))
}

/// An answer from our own zones, ready to be finished.
pub struct Own {
  pub bytes: Vec<u8>,
  pub code: Rcode,
  /// Whether other networks may get other answers.
  pub is_for_subnet: bool,
}

impl Server {
  /// `None` if the name isn't in one of our zones.
  #[must_use]
  pub fn own_answer(&self, asked: &Asked, now: &Now<'_>) -> Option<Own> {
    let mut above = std::iter::successors(Some(asked.key.as_slice()), |name| parent(name));
    let zone = above.find_map(|name| self.zones.get(name))?;
    let (reply, is_for_subnet) = zone.answer(asked, now);
    let bytes = reply.build(asked);
    Some(Own {
      code: bytes.as_ref().map_or(Rcode::SERVFAIL, |_| reply.code),
      bytes: bytes.or_else(|| Reply::new(Rcode::SERVFAIL).build(asked))?,
      is_for_subnet,
    })
  }

  /// Whether a client may get this over UDP. Whoever we know may ask as often as it wants.
  #[must_use]
  pub fn may_pass(&self, client: IpAddr, asked: &Asked, code: Rcode, second: u64) -> bool {
    let Some(most) = self.config.same_answers else {
      return true;
    };
    if self.config.is_for(client) {
      return true;
    }
    // Names that don't exist are easy to invent, and all have the same answer.
    let exists = code == Rcode::NOERROR;
    let what = (
      exists.then_some(&asked.key),
      asked.rtype.to_int(),
      code.to_int(),
    );
    self.same.may_pass(client, what, most, second)
  }

  fn status(&self) -> DnsStatus {
    let (entries, bytes) = self.cache.size();
    self.counts.status(&self.config, entries, bytes)
  }
}

/// What a rule of the config says to this question. `None` if its text is no answer.
#[must_use]
pub fn answer_of_rule(text: &str, asked: &Asked) -> Option<(Vec<u8>, Rcode)> {
  let mut reply = Reply::new(Rcode::NOERROR);
  match DnsAnswer::read(text)? {
    DnsAnswer::Code(code) => {
      reply.code = match code {
        DnsCode::NoError => Rcode::NOERROR,
        DnsCode::ServFail => Rcode::SERVFAIL,
        DnsCode::NxDomain => Rcode::NXDOMAIN,
        DnsCode::Refused => Rcode::REFUSED,
      };
    }
    DnsAnswer::Addresses(addresses) => {
      for address in addresses {
        let (rtype, data) = match address {
          IpAddr::V4(address) => (Rtype::A, address.octets().to_vec()),
          IpAddr::V6(address) => (Rtype::AAAA, address.octets().to_vec()),
        };
        if rtype == asked.rtype {
          reply.answers.push(Line {
            owner: asked.key.clone().into(),
            rtype,
            seconds: OF_RULE,
            data: data.into(),
          });
        }
      }
    }
  }
  Some((reply.build(asked)?, reply.code))
}

/// Whether an answer lives long enough to be given to somebody else.
#[must_use]
pub fn keep(reply: &Reply<'_>, asked: &Asked, cache: &Cache, now: Instant) -> Option<Kept> {
  Kept::new(reply, asked, &cache.config, now)
}
