//! Requests to AI models at work: which provider answers, who takes over when one can't, and what
//! it costs whom. `ai` reads and translates what they say, this crate decides with the config in
//! its hands. It also looks after the tools that such programs call.

mod account;
mod budget;
mod picker;
mod plan;
mod run;
mod stations;
mod status;
mod told;
mod tools;

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http::Response;
use http::request::Parts;
use http::uri::PathAndQuery;
use limentin_ai::Load;
use limentin_base::{Name, write_secret};
use limentin_config::{Ai, Config};
use limentin_http::Body;
use limentin_upstream::Scores;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::budget::Budgets;
use crate::stations::Stations;
use crate::status::Numbers;

pub use account::Report;
pub use budget::BudgetNews;
pub use limentin_ai::Call;
pub use picker::{Pick, Picked, Talk, pick};
pub use plan::{Asked, Plan};
pub use run::Reply;
pub use stations::StationStatus;
pub use status::{AiStatus, McpStatus, ProviderStatus, tell};
pub use tools::{ToolVisit, Tooling};

/// How long a model server may think about how busy it is.
const LOAD_TIMEOUT: Duration = Duration::from_secs(2);

/// Something to send to a server of a pool.
pub struct Errand<'a> {
  pub pool: &'a Name,
  pub head: &'a Parts,
  pub path: &'a PathAndQuery,
  pub body: Body,
  /// How long the head of the answer may take. `None`: as always.
  pub patience: Option<Duration>,
  /// Servers that already failed it.
  pub avoid: &'a [SocketAddr],
  pub only: Option<SocketAddr>,
  pub scores: Option<&'a Scores<'a>>,
  pub is_repeatable: bool,
}

/// The server that answered.
#[derive(Clone, Debug)]
pub struct Place {
  pub address: SocketAddr,
  /// For the logs.
  pub label: String,
  /// What it may call itself.
  pub names: Vec<String>,
  /// Stands for it in what a client gets.
  pub token: String,
}

pub struct Came {
  pub answer: Response<Body>,
  pub place: Place,
}

pub type Sending<'a> = Pin<Box<dyn Future<Output = Result<Came, String>> + Send + 'a>>;
pub type Reading = Pin<Box<dyn Future<Output = Result<Bytes, String>> + Send>>;

/// The way to the servers.
pub trait Post: Sync {
  /// An error says for people why nobody answered.
  fn send<'a>(&'a self, errand: Errand<'a>) -> Sending<'a>;
  /// What is in the file of a secret.
  fn secret(&self, file: &Path) -> Option<Bytes>;
}

/// The servers of a provider, to look after them.
pub trait Watched {
  /// The address of each, its name, and our own requests there.
  fn servers(&self, pool: &Name) -> Vec<(SocketAddr, String, usize)>;
  /// Gets a small page from one of them.
  fn read(&self, pool: &Name, address: SocketAddr, host: &str, path: &str) -> Reading;
}

/// The `[[ai]]` and `[[mcp]]` of one config.
pub struct Models {
  all: Vec<Arc<Service>>,
  tools: Vec<Arc<Tooling>>,
  /// Of the providers that say how busy they are.
  stations: HashMap<Name, Arc<Stations>>,
}

pub struct Service {
  pub config: Ai,
  stations: HashMap<Name, Arc<Stations>>,
  kept: Arc<Kept>,
}

/// What stays when the config changes.
#[derive(Default)]
struct Kept {
  budgets: Budgets,
  /// Whether the file with the usage is out of date.
  is_new: AtomicBool,
  /// By the model of the config, the provider and its model.
  numbers: Mutex<BTreeMap<[String; 3], Arc<Numbers>>>,
  /// Requests over the budget, by its name.
  over: Mutex<BTreeMap<String, u64>>,
}

impl Kept {
  fn numbers(&self, model: &str, provider: &Name, target: &str) -> Arc<Numbers> {
    let mut all = self.numbers.lock().unwrap_or_else(PoisonError::into_inner);
    let key = [model, provider.as_str(), target].map(str::to_owned);
    Arc::clone(all.entry(key).or_default())
  }
}

impl Models {
  /// It reads files.
  ///
  /// # Errors
  /// When a file with the usage can't be read.
  pub fn new(config: &Config, before: Option<&Self>) -> Result<Self, String> {
    let of_load = config
      .ai_providers
      .iter()
      .filter(|one| one.load_path.is_some());
    let stations: HashMap<Name, Arc<Stations>> = of_load
      .map(|one| {
        let known = before.and_then(|before| before.stations.get(&one.name));
        (one.name.clone(), known.cloned().unwrap_or_default())
      })
      .collect();
    let mut all = Vec::new();
    for ai in &config.ai {
      let known = before.and_then(|before| before.named(&ai.name));
      let kept = match known {
        Some(known) => Arc::clone(&known.kept),
        None => Arc::new(Kept {
          budgets: Budgets::load(ai.usage_file.as_deref())?,
          ..Kept::default()
        }),
      };
      kept.budgets.prepare(&ai.budgets);
      all.push(Arc::new(Service {
        config: ai.clone(),
        stations: stations.clone(),
        kept,
      }));
    }
    let tools = config.mcp.iter().map(|mcp| {
      let known = before.and_then(|before| before.tooling(&mcp.name));
      Arc::new(Tooling::new(mcp.clone(), known.map(|known| &**known)))
    });
    Ok(Self {
      all,
      tools: tools.collect(),
      stations,
    })
  }

  #[must_use]
  pub fn named(&self, name: &Name) -> Option<&Arc<Service>> {
    self.all.iter().find(|one| one.config.name == *name)
  }

  #[must_use]
  pub fn tooling(&self, name: &Name) -> Option<&Arc<Tooling>> {
    self.tools.iter().find(|one| one.config.name == *name)
  }

  /// Writes down what is used up, if that changed.
  ///
  /// # Errors
  /// Names the file.
  pub fn save(&self) -> Result<(), String> {
    for service in &self.all {
      let Some(file) = &service.config.usage_file else {
        continue;
      };
      let kept = &service.kept;
      if kept.is_new.swap(false, Ordering::AcqRel) {
        write_secret(file, &kept.budgets.write(SystemTime::now()))
          .inspect_err(|_| kept.is_new.store(true, Ordering::Release))?;
      }
    }
    Ok(())
  }

  /// What the other gateways don't know yet about the budgets, or everything. `me` is the name of
  /// this one, and each piece comes with the name of its `[[ai]]`.
  #[must_use]
  pub fn news(&self, me: &Name, everything: bool) -> Vec<(Name, BudgetNews)> {
    let of_one = |one: &Arc<Service>| {
      let news = one.kept.budgets.news(me, everything).into_iter();
      let name = one.config.name.clone();
      news.map(move |news| (name.clone(), news))
    };
    self.all.iter().flat_map(of_one).collect()
  }

  /// Hears from another gateway.
  pub fn hear(&self, me: &Name, ai: &Name, news: &BudgetNews) {
    if let Some(service) = self.named(ai) {
      service.kept.budgets.hear(me, news);
    }
  }

  /// Asks all servers how busy they are.
  pub async fn ask_around(&self, config: &Config, watched: &(impl Watched + Sync)) {
    let mut asked = JoinSet::new();
    let mut told: HashMap<&Name, Vec<(SocketAddr, usize, Load)>> = HashMap::new();
    for provider in &config.ai_providers {
      let (Some(path), Some(_)) = (&provider.load_path, self.stations.get(&provider.name)) else {
        continue;
      };
      told.insert(&provider.name, Vec::new());
      for (address, host, active) in watched.servers(&provider.pool) {
        let page = watched.read(&provider.pool, address, &host, path);
        let name = provider.name.clone();
        asked.spawn(async move {
          let page = timeout(LOAD_TIMEOUT, page).await.ok()?.ok()?;
          let load = Load::read(&String::from_utf8_lossy(&page))?;
          Some((name, (address, active, load)))
        });
      }
    }
    while let Some(answer) = asked.join_next().await {
      if let Ok(Some((name, one))) = answer
        && let Some(all) = told.get_mut(&name)
      {
        all.push(one);
      }
    }
    for (name, all) in told {
      if let Some(stations) = self.stations.get(name) {
        stations.told(all, Instant::now());
      }
    }
  }

  /// Whether anybody has to be asked.
  #[must_use]
  pub fn has_stations(&self) -> bool {
    !self.stations.is_empty()
  }
}

fn add(number: &AtomicU64, more: u64) {
  number.fetch_add(more, Ordering::Relaxed);
}
