//! Gateways that work together. Each one has a connection to each other one, and tells them news
//! or asks them something. What that is, this crate doesn't know.

mod link;
mod relay;
mod secret;
mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use aws_lc_rs::rand;
use bytes::Bytes;
use http::uri::Authority;
use limentin_base::{Level, Name};
use limentin_config::{Cluster as Config, Members};
use serde::Serialize;
use tokio::net::{TcpListener, lookup_host};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::sleep;

use crate::link::Link;
pub use crate::relay::Carried;
use crate::relay::Relay;
use crate::secret::Identity;
pub use crate::secret::Secrets;
use crate::wire::Hello;

/// From others at the same time. Somebody who isn't one of them can take these places too, but
/// only for a moment.
const CONNECTIONS: usize = 256;
/// Gateways that a name in DNS may stand for. Each of them talks to all others.
const MOST_FOUND: usize = 64;
/// How often a name in DNS is asked again.
const LOOK_AGAIN: Duration = Duration::from_secs(3);

pub type Answering = Pin<Box<dyn Future<Output = Bytes> + Send>>;

/// Whoever knows what is said between gateways.
pub trait Host: Send + Sync + 'static {
  /// Somebody has news. It is called in the order in which they were told.
  fn hear(&self, from: &Name, news: Bytes);

  /// Somebody asks something.
  fn answer(&self, from: &Name, question: Bytes) -> Answering;

  /// What somebody has to know who has just come.
  fn everything(&self) -> Vec<Bytes>;

  /// A datagram that arrived at another gateway. It must be quick.
  fn carry(&self, from: &Name, carried: Carried<'_>);
}

/// This gateway among the others.
pub struct Cluster {
  me: Hello,
  name: Name,
  identity: Identity,
  silence: Duration,
  host: Weak<dyn Host>,
  relay: Arc<Relay>,
  links: Mutex<Links>,
  listener: Mutex<Option<TcpListener>>,
  accepting: Mutex<Vec<JoinHandle<()>>>,
}

#[derive(Default)]
struct Links {
  members: Option<Members>,
  all: BTreeMap<String, Dialing>,
  looking: Option<JoinHandle<()>>,
}

struct Dialing {
  link: Arc<Link>,
  task: JoinHandle<()>,
}

impl Drop for Dialing {
  fn drop(&mut self) {
    self.task.abort();
  }
}

/// Another gateway, as this one sees it.
#[derive(Clone, Debug, Serialize)]
pub struct MemberStatus {
  /// Its address, as long as it has never said its name.
  pub name: String,
  pub address: String,
  pub is_here: bool,
  /// Since it came or went.
  pub seconds: u64,
  pub round_trip_ms: Option<f64>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Cluster {
  /// Opens the address for the others. Nothing is said or heard before [`Cluster::start`].
  ///
  /// # Errors
  /// When the address can't be opened.
  pub async fn open(
    config: &Config,
    secrets: &Secrets,
    host: Weak<dyn Host>,
  ) -> Result<Arc<Self>, String> {
    let wrong = |error: &dyn std::fmt::Display| format!("cluster: {}: {error}", config.listen);
    let listener = TcpListener::bind(config.listen).await;
    let listener = listener.map_err(|error| wrong(&error))?;
    let mut run = [0; 8];
    rand::fill(&mut run).map_err(|error| wrong(&error))?;
    let run = u64::from_be_bytes(run);
    let relay = Relay::new(config.listen, run, secrets).map_err(|error| wrong(&error))?;
    Ok(Arc::new(Self {
      me: Hello {
        name: config.name.to_string(),
        run,
      },
      relay: Arc::new(relay),
      name: config.name.clone(),
      identity: Identity::new(secrets)?,
      silence: config.silence,
      host,
      links: Mutex::default(),
      listener: Mutex::new(Some(listener)),
      accepting: Mutex::default(),
    }))
  }

  /// Lets the others in, and looks for them.
  pub fn start(self: &Arc<Self>, members: &Members) {
    let listener = lock(&self.listener).take();
    if let Some(listener) = listener {
      let accepting = tokio::spawn(accept(listener, Arc::downgrade(self)));
      let carrying = tokio::spawn(carry(Arc::clone(&self.relay), self.host.clone()));
      *lock(&self.accepting) = vec![accepting, carrying];
    }
    self.look_for(members);
  }

  /// Which gateways there are from now on.
  pub fn look_for(self: &Arc<Self>, members: &Members) {
    let mut links = lock(&self.links);
    if links.members.as_ref() == Some(members) {
      return;
    }
    links.members = Some(members.clone());
    if let Some(looking) = links.looking.take() {
      looking.abort();
    }
    match members {
      Members::Listed(all) => {
        let others = all.iter().filter(|(name, _)| *name != self.name);
        let others = others.map(|(name, address)| (address.to_string(), Some(name.clone())));
        self.dial(&mut links, others.collect());
      }
      Members::Dns(name) => {
        let looking = look_again_and_again(Arc::downgrade(self), name.clone());
        links.looking = Some(tokio::spawn(looking));
      }
    }
  }

  fn dial(self: &Arc<Self>, links: &mut Links, wanted: BTreeMap<String, Option<Name>>) {
    links.all.retain(|address, dialing| {
      wanted
        .get(address)
        .is_some_and(|name| *name == dialing.link.expected)
    });
    for (address, expected) in wanted {
      links.all.entry(address).or_insert_with_key(|address| {
        let link = Arc::new(Link::new(address.clone(), expected));
        let task = tokio::spawn(Arc::clone(&link).keep(Arc::downgrade(self)));
        Dialing { link, task }
      });
    }
  }

  #[must_use]
  pub fn name(&self) -> &Name {
    &self.name
  }

  fn all(&self) -> Vec<Arc<Link>> {
    let links = lock(&self.links);
    links
      .all
      .values()
      .map(|one| Arc::clone(&one.link))
      .collect()
  }

  /// Tells everybody who is here. Whoever isn't gets to know everything on coming back.
  pub fn tell(&self, news: &Bytes) {
    for link in self.all() {
      link.tell(news.clone());
    }
  }

  /// Asks everybody who is here, and says what each one answered within the time.
  pub async fn ask(&self, question: &Bytes, time: Duration) -> Vec<(Name, Option<Bytes>)> {
    let mut asked = Vec::new();
    for link in self.all() {
      let Some(name) = link.name().filter(|_| link.is_here()) else {
        continue;
      };
      let question = question.clone();
      asked.push((
        name,
        tokio::spawn(async move { link.ask(question, time).await }),
      ));
    }
    let mut answers = Vec::new();
    for (name, asked) in asked {
      answers.push((name, asked.await.ok().flatten()));
    }
    answers
  }

  /// Sends a datagram to another gateway. `false` when that one isn't here.
  pub fn pass_on(&self, who: &Name, carried: &Carried<'_>) -> bool {
    let links = lock(&self.links);
    let mut links = links.all.values();
    let to = links.find_map(|one| one.link.place_of(who));
    to.is_some_and(|to| self.relay.send(to, carried))
  }

  /// Asks only one of them.
  pub async fn ask_one(&self, who: &Name, question: &Bytes, time: Duration) -> Option<Bytes> {
    let all = self.all().into_iter();
    let mut found = all.filter(|link| link.is_here() && link.name().as_ref() == Some(who));
    found.next()?.ask(question.clone(), time).await
  }

  /// The others who are here.
  #[must_use]
  pub fn here(&self) -> Vec<Name> {
    let all = self.all();
    let here = all.iter().filter(|link| link.is_here());
    here.filter_map(|link| link.name()).collect()
  }

  #[must_use]
  pub fn status(&self) -> Vec<MemberStatus> {
    let all = self.all();
    let others = all.iter().filter(|link| !link.is_myself());
    others.map(|link| link.status()).collect()
  }

  /// Leaves the others. They notice at once.
  pub fn stop(&self) {
    let accepting = std::mem::take(&mut *lock(&self.accepting));
    accepting.iter().for_each(JoinHandle::abort);
    let mut links = lock(&self.links);
    if let Some(looking) = links.looking.take() {
      looking.abort();
    }
    links.all.clear();
  }
}

impl Drop for Cluster {
  fn drop(&mut self) {
    self.stop();
  }
}

async fn accept(listener: TcpListener, cluster: Weak<Cluster>) {
  let places = Arc::new(Semaphore::new(CONNECTIONS));
  // Everything in here ends with this task.
  let mut served = tokio::task::JoinSet::new();
  loop {
    let Ok(place) = Arc::clone(&places).acquire_owned().await else {
      return;
    };
    let accepted = listener.accept().await;
    while served.try_join_next().is_some() {}
    let Some(cluster) = cluster.upgrade() else {
      return;
    };
    match accepted {
      Ok((stream, from)) => {
        served.spawn(async move {
          link::serve(cluster, stream, from).await;
          drop(place);
        });
      }
      Err(error) => {
        Level::Error.log(&format!("cluster: {error}"));
        sleep(Duration::from_millis(100)).await;
      }
    }
  }
}

async fn carry(relay: Arc<Relay>, host: Weak<dyn Host>) {
  let mut room = vec![0; relay::LONGEST];
  loop {
    let came = relay.receive(&mut room).await;
    let Some(host) = host.upgrade() else {
      return;
    };
    if let Some((from, carried)) = came {
      host.carry(&from, carried);
    }
  }
}

async fn look_again_and_again(cluster: Weak<Cluster>, name: Authority) {
  loop {
    let found = lookup_host(name.as_str()).await;
    let Some(cluster) = cluster.upgrade() else {
      return;
    };
    // Without an answer, everybody stays who was there before.
    if let Ok(found) = found {
      let found = found.map(|address: SocketAddr| (address.to_string(), None));
      // All of them take the same ones.
      let found: BTreeSet<_> = found.collect();
      let found: BTreeMap<_, _> = found.into_iter().take(MOST_FOUND).collect();
      if !found.is_empty() {
        cluster.dial(&mut lock(&cluster.links), found);
      }
    }
    drop(cluster);
    sleep(LOOK_AGAIN).await;
  }
}

fn since(moment: Instant) -> u64 {
  moment.elapsed().as_secs()
}

#[cfg(test)]
mod tests;
