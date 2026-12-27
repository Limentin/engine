use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};
use std::time::SystemTime;

use bytes::Bytes;
use limentin_access::{Access, Passwords};
use limentin_base::{Name, Names};
use limentin_calls::Doors;
use limentin_cluster::Secrets;
use limentin_config::{Action, AnswerBody, Config, Rule, WebRtc};
use limentin_devices::Devices;
use limentin_files::Folder;
use limentin_lane::Plan;
use limentin_limits::Limiters;
use limentin_models::Models;
use limentin_plugin_host::Plugins;
use limentin_quic::PeerNumbers;
use limentin_rules::Tables;
use limentin_streams::Dns;
use limentin_tls::Tls;
use limentin_tunnels::ForwardProxies;
use limentin_upstream::Pools;
use limentin_waf::Waf;
use tokio::sync::{Semaphore, watch};
use tokio::task::spawn_blocking;

use crate::backend::{Backend, Quic};
use crate::cached::Answers;
use crate::gateway::Gateway;
use crate::record::Observer;
use crate::scripts::Scripts;
use crate::together::Others;
use crate::web::outside;
use limentin_limits::caps::Counters;

/// Copies of requests that may be on their way at the same time. They are never worth a request that
/// somebody waits for.
const MOST_COPIES: usize = 1000;

type Stamp = (SystemTime, u64);

/// One config and everything made from it. A request keeps the snapshot it started with.
pub struct Snapshot {
  pub config: Config,
  /// Which requests are ordinary.
  pub plan: Plan,
  pub tls: Arc<Tls>,
  pub pools: Pools,
  files: Arc<Files>,
  pub plugins: Arc<Plugins>,
  pub proxies: ForwardProxies,
  pub devices: Devices,
  pub models: Arc<Models>,
  pub access: Arc<Access>,
  pub waf: Arc<Waf>,
  pub dns: Arc<Dns>,
  /// Long requests that filters may look at, at the same time.
  pub filtering: Arc<Semaphore>,
  /// How often something happened, for rules.
  pub counts: limentin_limits::Counters,
  pub limiters: Limiters,
  pub copies: Arc<Semaphore>,
  pub observer: Observer,
  backends: Names<Backend>,
  counters: Names<Arc<Counters>>,
  /// For each address with TLS: turns true once other clients are let in than before, such as after
  /// a certificate was revoked. Then the connections from before have to end.
  outdated: HashMap<SocketAddr, watch::Sender<bool>>,
  /// They stay too, with all that is in them.
  caches: HashMap<Name, Arc<Answers>>,
  /// For calls. They stay when the config changes.
  pub doors: Arc<Doors>,
  /// The other gateways, if this one works with some. It stays too.
  pub others: Arc<OnceLock<Arc<dyn Others>>>,
  /// What all of them know.
  pub secrets: Option<Secrets>,
  /// Whoever uses it. Calls need that when they are over.
  pub gateway: Arc<OnceLock<Weak<Gateway>>>,
}

/// What rules need from files.
struct Files {
  tables: Tables,
  passwords: HashMap<PathBuf, Passwords>,
  answers: HashMap<PathBuf, (Option<Stamp>, Bytes)>,
  folders: HashMap<PathBuf, Arc<Folder>>,
}

impl Files {
  fn load(config: &Config, before: Option<&Self>) -> Result<Self, String> {
    let tables = Tables::load(&config.tables, before.map(|before| &before.tables))?;
    let mut files = Self {
      tables,
      passwords: HashMap::new(),
      answers: HashMap::new(),
      folders: HashMap::new(),
    };
    let routes = config.virtual_servers.iter().flat_map(|one| &one.routes);
    for path in routes.filter_map(|route| Some(&route.files.as_ref()?.folder)) {
      let folder = Arc::new(Folder::new(path)?);
      files.folders.insert(path.clone(), folder);
    }
    let servers = config.virtual_servers.iter();
    let lists = servers.flat_map(|server| {
      let routes = server.routes.iter().map(|route| &route.rules);
      routes.chain([&server.rules])
    });
    let lists = lists.chain(config.streams.iter().map(|stream| &stream.rules));
    for action in lists.flatten().flat_map(|rule: &Rule| &rule.actions) {
      match action {
        Action::Password(password) => {
          let file = &password.file;
          if !files.passwords.contains_key(file) {
            files.passwords.insert(file.clone(), Passwords::load(file)?);
          }
        }
        Action::Answer(answer) => {
          if let AnswerBody::File(file) = &answer.body {
            let stamp = stamp(file);
            let content =
              std::fs::read(file).map_err(|error| format!("{}: {error}", file.display()))?;
            files.answers.insert(file.clone(), (stamp, content.into()));
          }
        }
        _ => {}
      }
    }
    let proxies = || config.forward_proxies.iter();
    let of_devices = config.mqtt.iter();
    let of_devices = of_devices.filter_map(|one| one.passwords.as_ref());
    let of_proxies = proxies().filter_map(|proxy| proxy.sign_in.passwords.as_ref());
    for file in of_proxies.chain(of_devices) {
      if !files.passwords.contains_key(file) {
        files.passwords.insert(file.clone(), Passwords::load(file)?);
      }
    }
    let next = proxies().filter_map(|proxy| proxy.next.as_ref()?.sign_in.as_ref());
    let relays = config.webrtc.iter().filter_map(|one| one.relay.as_ref());
    let relays = relays.filter_map(|relay| relay.secret_file.as_ref());
    let brokers = config.mqtt.iter();
    let brokers = brokers.filter_map(|one| one.broker_login.as_ref()?.password.as_ref());
    let providers = config.ai_providers.iter();
    let providers = providers.filter_map(|one| one.key_file.as_ref());
    let cluster = config.cluster.iter().map(|cluster| &cluster.secret_file);
    for file in relays
      .chain(cluster)
      .chain(next.map(|(_, file)| file))
      .chain(brokers)
      .chain(providers)
    {
      let stamp = stamp(file);
      let secret = std::fs::read(file).map_err(|error| format!("{}: {error}", file.display()))?;
      if secret.trim_ascii().is_empty() {
        return Err(format!("{}: there is no secret in it", file.display()));
      }
      files.answers.insert(file.clone(), (stamp, secret.into()));
    }
    Ok(files)
  }

  fn have_changed(&self) -> bool {
    let mut answers = self.answers.iter();
    self.tables.have_new_files()
      || self.passwords.values().any(Passwords::has_new_file)
      || answers.any(|(file, (before, _))| stamp(file) != *before)
  }
}

fn processors() -> usize {
  std::thread::available_parallelism().map_or(1, usize::from)
}

fn stamp(file: &PathBuf) -> Option<Stamp> {
  let about = std::fs::metadata(file).ok()?;
  Some((about.modified().ok()?, about.len()))
}

impl Snapshot {
  /// # Errors
  /// When something outside the config can't be used, such as the file of a secret.
  pub async fn new(config: Config, before: Option<&Self>) -> Result<Self, String> {
    let (tls, files, plugins, access, waf, models, dns, secrets) = {
      let config = config.clone();
      let plugins = before.map(|before| Arc::clone(&before.plugins));
      let before = before.map(|before| {
        (
          Arc::clone(&before.tls),
          Arc::clone(&before.files),
          Arc::clone(&before.access),
          Arc::clone(&before.waf),
          Arc::clone(&before.models),
          Arc::clone(&before.dns),
        )
      });
      // It reads files.
      spawn_blocking(move || {
        // An address with TLS can't open without any certificate.
        limentin_acme::fill_in(&config)?;
        let before = before.as_ref();
        let tls = before.map(|(tls, ..)| &**tls);
        let files = before.map(|(_, files, ..)| &**files);
        let access = before.map(|(_, _, access, ..)| &**access);
        let waf = before.map(|(.., waf, _, _)| &**waf);
        let models = before.map(|(.., models, _)| &**models);
        let dns = before.map(|(.., dns)| &**dns);
        // Several gateways make the same keys of what they all know.
        let secrets = config.cluster.as_ref();
        let secrets = secrets.map(|cluster| Secrets::load(&cluster.secret_file));
        let secrets = secrets.transpose()?;
        let key = |purpose| secrets.as_ref().map(|secrets| secrets.key(purpose));
        Ok::<_, String>((
          Tls::load(&config, tls)?,
          Files::load(&config, files)?,
          Plugins::load(&config.plugins, plugins.as_deref())?,
          Access::load(&config, access, key("sign-ins"), outside)?,
          Waf::load(&config, waf, key("riddles"))?,
          Models::new(&config, models)?,
          Dns::load(&config, dns)?,
          secrets,
        ))
      })
      .await
      .map_err(|error| error.to_string())??
    };
    plugins.try_all().await?;
    let known = |pool: &Name| before.and_then(|before| before.backends.get(pool));
    let mut quics = HashMap::new();
    for pool in &config.pools {
      let known = known(&pool.name).and_then(|backend| backend.quic.as_ref());
      if let Some(quic) = Quic::of(pool, &tls, config.limits.connect_timeout, known) {
        quics.insert(pool.name.clone(), quic);
      }
    }
    let mut scripts = HashMap::new();
    for pool in &config.pools {
      let known = known(&pool.name).and_then(|backend| backend.scripts.as_ref());
      if let Some(one) = Scripts::of(pool, config.limits.connect_timeout, known) {
        scripts.insert(pool.name.clone(), one);
      }
    }
    let other = |pool: &Name| {
      let scripts = scripts.get(pool).map(Scripts::asker);
      scripts.or_else(|| quics.get(pool).map(Quic::asker))
    };
    let cookies = secrets.as_ref().map(|secrets| secrets.key("cookies"));
    let known_pools = before.map(|before| &before.pools);
    let pools = Pools::new(&config, &tls, known_pools, cookies, other).await?;
    let mut backends = Names::default();
    for pool in &config.pools {
      let Some(dial) = pools.get(&pool.name).map(|pool| pool.dial()) else {
        continue;
      };
      let known = known(&pool.name).filter(|backend| backend.fits(dial));
      let backend = known.map_or_else(
        || {
          let (quic, scripts) = (quics.get(&pool.name), scripts.get(&pool.name));
          Backend::new(dial.clone(), quic.cloned(), scripts.cloned())
        },
        Clone::clone,
      );
      backends.insert(pool.name.clone(), backend);
    }
    let servers = config.virtual_servers.iter().map(|server| &server.name);
    let streams = config.streams.iter().map(|stream| &stream.name);
    let counters = servers
      .chain(streams)
      .map(|name| {
        let counters = before
          .and_then(|before| before.counters.get(name))
          .map_or_else(|| Arc::new(Counters::default()), Arc::clone);
        (name.clone(), counters)
      })
      .collect();
    let mut outdated = HashMap::new();
    for address in config.listeners.iter().map(|listener| listener.address) {
      let Some(now) = tls.get(address) else {
        continue;
      };
      let known = before
        .filter(|before| {
          let then = before.tls.get(address);
          then.is_some_and(|then| now.has_demands_of(then))
        })
        .and_then(|before| before.outdated.get(&address).cloned());
      outdated.insert(address, known.unwrap_or_else(|| watch::Sender::new(false)));
    }
    let caches = config.caches.iter().map(|cache| {
      let known = before.and_then(|before| before.caches.get(&cache.name));
      let known = known.filter(|known| known.config == *cache);
      let cache = known.map_or_else(|| Answers::start(cache.clone()), Arc::clone);
      (cache.config.name.clone(), cache)
    });
    let caches = caches.collect();
    let file = |file: &Path| Some(files.answers.get(file)?.1.clone());
    let known = before.map(|before| &before.proxies);
    let proxies = ForwardProxies::new(&config, &tls, file, known)?;
    let observer = Observer::new(&config, before.map(|before| &before.observer))?;
    Ok(Self {
      devices: Devices::new(&config, before.map(|before| &before.devices)),
      models: Arc::new(models),
      proxies,
      caches,
      doors: before
        .map(|before| Arc::clone(&before.doors))
        .unwrap_or_default(),
      gateway: before
        .map(|before| Arc::clone(&before.gateway))
        .unwrap_or_default(),
      others: before
        .map(|before| Arc::clone(&before.others))
        .unwrap_or_default(),
      secrets,
      observer,
      counts: limentin_limits::Counters::new(&config.counters, before.map(|before| &before.counts)),
      limiters: Limiters::new(&config.limiters, before.map(|before| &before.limiters)),
      copies: before.map_or_else(
        || Arc::new(Semaphore::new(MOST_COPIES)),
        |before| Arc::clone(&before.copies),
      ),
      plan: Plan::new(&config),
      config,
      tls: Arc::new(tls),
      files: Arc::new(files),
      plugins: Arc::new(plugins),
      access: Arc::new(access),
      waf: Arc::new(waf),
      dns: Arc::new(dns),
      filtering: before.map_or_else(
        || Arc::new(Semaphore::new(processors())),
        |before| Arc::clone(&before.filtering),
      ),
      pools,
      backends,
      counters,
      outdated,
    })
  }

  /// Turns true when a connection that starts now has to end.
  pub fn outdated(&self, address: SocketAddr) -> Option<watch::Receiver<bool>> {
    self.outdated.get(&address).map(watch::Sender::subscribe)
  }

  /// Ends the connections that `next` might not let in.
  pub fn make_way_for(&self, next: &Self) {
    for (address, outdated) in &self.outdated {
      let stays = next.outdated.get(address);
      if !stays.is_some_and(|stays| stays.same_channel(outdated)) {
        outdated.send_replace(true);
      }
    }
  }

  /// Whether a file that the config names is no longer the one that was read.
  pub fn have_new_files(&self) -> bool {
    self.tls.have_new_files()
      || self.files.have_changed()
      || self.plugins.have_new_files()
      || self.access.have_new_files()
      || self.waf.have_new_files()
      || self.dns.servers.have_new_files()
  }

  pub fn tables(&self) -> &Tables {
    &self.files.tables
  }

  pub fn passwords(&self, file: &Path) -> Option<&Passwords> {
    self.files.passwords.get(file)
  }

  pub fn caches(&self) -> impl Iterator<Item = &Arc<Answers>> {
    let configs = self.config.caches.iter();
    configs.filter_map(|config| self.caches.get(&config.name))
  }

  pub fn cache(&self, name: &Name) -> Option<&Arc<Answers>> {
    self.caches.get(name)
  }

  /// A folder that a route serves.
  pub fn folder(&self, path: &Path) -> Option<&Arc<Folder>> {
    self.files.folders.get(path)
  }

  /// Closes files that nobody wants any more.
  pub fn tidy(&self) {
    self.files.folders.values().for_each(|folder| folder.tidy());
  }

  /// The content of a file that a rule answers with.
  pub fn answer_file(&self, file: &Path) -> Option<Bytes> {
    self
      .files
      .answers
      .get(file)
      .map(|(_, content)| content.clone())
  }

  pub fn relay_secret(&self, calls: &WebRtc) -> Option<Bytes> {
    self.answer_file(calls.relay.as_ref()?.secret_file.as_ref()?)
  }

  pub fn backend(&self, pool: &Name) -> Option<&Backend> {
    self.backends.get(pool)
  }

  /// The connections of pools that are asked over HTTP/3.
  pub fn http3_pools(&self) -> Vec<(&str, PeerNumbers)> {
    let pools = self.config.pools.iter();
    let all = pools.filter_map(|pool| {
      let quic = self.backend(&pool.name)?.quic.as_ref()?;
      Some((pool.name.as_str(), quic.peers.numbers()))
    });
    all.collect()
  }

  /// Of a virtual server or a stream.
  pub fn counters(&self, server: &Name) -> Option<&Arc<Counters>> {
    self.counters.get(server)
  }
}
