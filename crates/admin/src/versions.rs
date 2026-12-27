use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as Fast, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use http::Method;
use limentin_base::{Level, Name, log};
use limentin_config::Config;
use limentin_proxy::{Before, Gateway, Status};
use limentin_share::{
  Answer, Configs, Doing, Inheritance, Line, NotEverywhere, Share, ShareStatus, Version, now,
};
use tokio::sync::{Mutex, watch};
use tokio::task::spawn_blocking;
use tokio::time::sleep;

use crate::changes::{Change, Changes, Who, append, as_date};
use crate::client::call;
use crate::server::Remote;

/// How many configs to remember.
const HISTORY: usize = 50;
/// How long to try when another gateway changes something at the same time.
const PATIENCE: Duration = Duration::from_secs(8);
/// How long a change may take that began on another gateway.
const PROMISE: Duration = Duration::from_secs(45);
/// How long clients of a shared address hear that they should connect again, before it moves.
const GOODBYE: Duration = Duration::from_secs(2);

/// Applies configs one after the other and remembers them.
pub struct Admin {
  gateway: Arc<Gateway>,
  /// The name of this gateway, for when there are several.
  name: String,
  file: PathBuf,
  share: Arc<Share>,
  /// Newest first. Held while the config changes.
  versions: Mutex<VecDeque<Version>>,
  /// The newest again, for those who can't wait.
  now: Fast<Version>,
  /// The gateway whose change could begin at any moment, and until when that counts.
  promised: Fast<Option<(Name, Instant)>>,
  /// The process that has taken over, once there is one.
  successor: watch::Sender<Option<u32>>,
  changes: Changes,
  /// Why the config of another gateway can't be used, so that it is said only once.
  trouble: Fast<String>,
}

/// Why a change didn't happen.
#[derive(Debug, Eq, PartialEq)]
pub enum Refused {
  /// The config is wrong, or can't be applied.
  Config(String),
  /// Somebody else changed it first.
  Outdated(u64),
  /// Somebody else is changing it, on this gateway or on another one.
  Busy,
}

/// A change that did.
#[derive(Debug, Eq, PartialEq)]
pub struct Applied {
  pub version: u64,
  /// What only a restart can change.
  pub notes: Vec<String>,
}

fn lock<T>(fast: &Fast<T>) -> MutexGuard<'_, T> {
  fast.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Admin {
  /// Starts the gateway with the config of a file. `name` is who it is among several.
  ///
  /// # Errors
  /// Says what is wrong with the file, or what the gateway can't open.
  pub async fn start(file: PathBuf, name: &str) -> Result<Arc<Self>, String> {
    let (text, config) = read(&file, name)?;
    let gateway = Gateway::prepare(config, Before::default()).await?;
    let first = Version {
      number: 1,
      from: "file".to_owned(),
      at: now(),
      text,
    };
    let admin = Self::new(gateway, file, name, VecDeque::from([first]));
    admin.gateway.open().await?;
    admin.share.start(admin.as_configs()).await?;
    Ok(admin)
  }

  fn new(
    gateway: Arc<Gateway>,
    file: PathBuf,
    name: &str,
    versions: VecDeque<Version>,
  ) -> Arc<Self> {
    let admin = Arc::new(Self {
      name: name.to_owned(),
      file,
      share: Share::new(&gateway),
      gateway,
      now: Fast::new(versions.front().cloned().unwrap_or_default()),
      versions: Mutex::new(versions),
      promised: Fast::default(),
      successor: watch::Sender::new(None),
      changes: Changes::default(),
      trouble: Fast::default(),
    });
    let api = Remote(Arc::downgrade(&admin));
    admin.gateway.answer_with(Arc::new(api));
    admin
  }

  fn as_configs(self: &Arc<Self>) -> Weak<dyn Configs> {
    Arc::downgrade(self) as _
  }

  /// Takes over from the gateway that runs with this file, without a moment in which nobody
  /// listens. It goes on with the config that is in use, which may be newer than the file.
  ///
  /// # Errors
  /// Says why it can't. Then the other one goes on as before.
  pub async fn take_over(file: PathBuf, name: &str) -> Result<Arc<Self>, String> {
    let (_, config) = read(&file, name)?;
    let socket = config.admin_socket;
    let socket = socket.ok_or("only a gateway with a config API can be replaced while it runs")?;
    let place = call(&socket, Method::POST, "/handover", String::new()).await?;
    let given = spawn_blocking(move || Inheritance::receive(Path::new(&place))).await;
    let given = given.map_err(|error| error.to_string())?;
    let mut given = given.map_err(|error| format!("the running gateway: {error}"))?;
    let versions = VecDeque::from(std::mem::take(&mut given.versions));
    let now = versions
      .front()
      .ok_or("the running gateway has no config")?;
    let wrong = |error| format!("this version can't use config {}: {error}", now.number);
    let config = Config::parse_for(&now.text, name).map_err(wrong)?;
    let before = Before {
      sockets: std::mem::take(&mut given.sockets),
      run: Some(given.run),
    };
    let gateway = Gateway::prepare(config, before).await?;
    let admin = Self::new(gateway, file, name, versions);
    let open = admin.gateway.open();
    admin
      .share
      .take_over(given, admin.as_configs(), open)
      .await?;
    Ok(admin)
  }

  /// Gives everything to the process on the other side.
  pub(crate) async fn hand_over(&self, line: UnixStream) -> Result<(), String> {
    // The config stays as it is until then.
    let versions = self.versions.lock().await;
    let line = Line::new(line).map_err(|error| error.to_string())?;
    let all = versions.iter().cloned().collect();
    let id = self.share.hand_over(line, all).await?;
    self.successor.send_replace(Some(id));
    Ok(())
  }

  /// Waits until another process has taken over, and tells its process id. Then only
  /// [`Admin::stop`] is left to do.
  pub async fn succeeded(&self) -> u32 {
    let mut successor = self.successor.subscribe();
    loop {
      let known = *successor.borrow_and_update();
      if let Some(id) = known {
        return id;
      }
      if successor.changed().await.is_err() {
        std::future::pending::<()>().await;
      }
    }
  }

  /// Lets open requests finish, and leaves the other gateways after that. A shared address goes to
  /// the next gateway first, because nobody would let new clients in there until then.
  pub async fn stop(&self) {
    if self.share.has_addresses() {
      self.gateway.send_clients_away();
      sleep(GOODBYE).await;
      self.share.leave().await;
    }
    self.gateway.stop().await;
    self.share.leave().await;
  }

  #[must_use]
  pub fn gateway(&self) -> &Arc<Gateway> {
    &self.gateway
  }

  /// Where the config wants the API.
  #[must_use]
  pub fn admin_socket(&self) -> Option<PathBuf> {
    self.gateway.config().admin_socket
  }

  pub(crate) fn status(&self) -> Status {
    self.gateway.status()
  }

  /// About the other gateways, if there are any.
  pub(crate) fn others(&self) -> Option<ShareStatus> {
    self.share.status()
  }

  /// The number of the config in use.
  pub(crate) fn number(&self) -> u64 {
    lock(&self.now).number
  }

  /// Newest first.
  pub(crate) fn changes(&self) -> Vec<Change> {
    self.changes.all()
  }

  /// For the log of the changes.
  pub(crate) async fn write_down(
    &self,
    who: &Who,
    did: String,
    with: String,
    refused: Option<String>,
  ) {
    let change = Change {
      at: as_date(now()),
      gateway: self.name.clone(),
      who: who.title().to_owned(),
      role: who.role.name(),
      from: who
        .client
        .map_or_else(|| "socket".to_owned(), |client| client.to_string()),
      did,
      with,
      refused,
      config: self.number(),
    };
    self.changes.remember(change.clone());
    if let Some(file) = self.gateway.config().admin.change_log {
      let written = spawn_blocking(move || append(&file, &change)).await;
      if let Ok(Err(error)) = written {
        Level::Error.log(&format!("a change is missing in the change log: {error}"));
      }
    }
  }

  /// Newest first.
  pub(crate) async fn history(&self) -> Vec<Version> {
    self.versions.lock().await.iter().cloned().collect()
  }

  pub(crate) fn parse(&self, text: &str) -> Result<Config, String> {
    Config::parse_for(text, &self.name).map_err(|error| error.to_string())
  }

  /// The text that a change would lead to, if this gateway can use it.
  pub(crate) fn try_out(
    &self,
    change: impl Fn(&str) -> Result<String, String>,
  ) -> Result<String, String> {
    let now = lock(&self.now).clone();
    let text = change(&now.text)?;
    self.parse(&text).map(|_| text)
  }

  /// Makes a new config out of the current one and applies it, here and on the other gateways.
  pub(crate) async fn change(
    &self,
    from: &str,
    expected: Option<u64>,
    change: impl Fn(&str) -> Result<String, String>,
  ) -> Result<Applied, Refused> {
    let start = Instant::now();
    loop {
      match self.try_change(from, expected, &change).await {
        Err(Refused::Busy) if start.elapsed() < PATIENCE => {
          // Two gateways that got in each other's way must not do so again.
          sleep(Duration::from_millis(fastrand::u64(50..300))).await;
        }
        done => return done,
      }
    }
  }

  async fn try_change(
    &self,
    from: &str,
    expected: Option<u64>,
    change: impl Fn(&str) -> Result<String, String>,
  ) -> Result<Applied, Refused> {
    let mut versions = self.versions.lock().await;
    if self.is_promised_to_another(None) {
      return Err(Refused::Busy);
    }
    let before = lock(&self.now).clone();
    if expected.is_some_and(|expected| expected != before.number) {
      return Err(Refused::Outdated(before.number));
    }
    let text = change(&before.text).map_err(Refused::Config)?;
    let config = self.parse(&text).map_err(Refused::Config)?;
    if text == before.text && self.share.has_same_config() {
      // Every gateway reads the file again after a change, and only the first one changes anything.
      let notes = self.gateway.apply(config).await.map_err(Refused::Config)?;
      return Ok(Applied {
        version: before.number,
        notes,
      });
    }
    let from = match self.share.has_same_config() {
      true => format!("{from}, on {}", self.name),
      false => from.to_owned(),
    };
    let new = Version {
      number: before.number + 1,
      from,
      at: now(),
      text,
    };
    let changing = self
      .share
      .prepare(&new)
      .await
      .map_err(|error| match error {
        NotEverywhere::Busy => Refused::Busy,
        NotEverywhere::No(why) => Refused::Config(why),
      })?;
    let mut notes = self.gateway.apply(config).await.map_err(Refused::Config)?;
    self.keep(&mut versions, new.clone(), &notes);
    let Some(changing) = changing else {
      return Ok(Applied {
        version: new.number,
        notes,
      });
    };
    let back = Version {
      number: new.number + 1,
      from: format!(
        "config {}, because not all could use {}",
        before.number, new.number
      ),
      at: now(),
      text: before.text,
    };
    match changing.take(&new, &back).await {
      Ok(missing) => {
        let missing = missing.iter();
        notes.extend(missing.map(|name| format!("{name} isn't here and gets it on coming back")));
        Ok(Applied {
          version: new.number,
          notes,
        })
      }
      Err(why) => {
        let config = self.parse(&back.text).map_err(Refused::Config)?;
        let notes = self.gateway.apply(config).await.map_err(Refused::Config)?;
        self.keep(&mut versions, back, &notes);
        Err(Refused::Config(format!("all went back, because {why}")))
      }
    }
  }

  fn keep(&self, versions: &mut VecDeque<Version>, new: Version, notes: &[String]) {
    log(&format!(
      "config {} is in use, from: {}",
      new.number, new.from
    ));
    for note in notes {
      Level::Warning.log(note);
    }
    lock(&self.now).clone_from(&new);
    lock(&self.trouble).clear();
    versions.push_front(new);
    versions.truncate(HISTORY);
  }

  fn is_promised_to_another(&self, by: Option<&Name>) -> bool {
    let promised = lock(&self.promised);
    let promised = promised
      .as_ref()
      .filter(|(_, until)| *until > Instant::now());
    promised.is_some_and(|(name, _)| Some(name) != by)
  }

  /// Uses a config that began on another gateway, only here.
  async fn take_it(&self, versions: &mut VecDeque<Version>, new: Version) -> Result<(), String> {
    let config = self.parse(&new.text)?;
    let notes = self.gateway.apply(config).await?;
    self.keep(versions, new, &notes);
    Ok(())
  }

  pub(crate) async fn return_to(&self, from: &str, number: u64) -> Result<Applied, Refused> {
    let old = self
      .history()
      .await
      .into_iter()
      .find(|version| version.number == number)
      .ok_or_else(|| Refused::Config(format!("config {number} is not remembered")))?;
    let from = format!("{from}: back to config {number}");
    self.change(&from, None, |_| Ok(old.text.clone())).await
  }

  /// Reads the file again. If it can't be used, the gateway goes on as before.
  ///
  /// # Errors
  /// Says what is wrong with the file.
  pub async fn reload(&self) -> Result<Applied, Refused> {
    let (text, _) = read(&self.file, &self.name).map_err(Refused::Config)?;
    self.change("file", None, |_| Ok(text.clone())).await
  }

  /// Writes the current config into the file, so that the next start uses it. The other gateways
  /// do the same.
  pub(crate) async fn save(&self) -> Result<(), String> {
    self.save_only_here().await?;
    self.share.save_everywhere().await
  }

  /// Whether the next start would use the config that is in use now.
  pub(crate) async fn is_saved(&self) -> bool {
    let now = lock(&self.now).text.clone();
    let file = self.file.clone();
    let in_file = spawn_blocking(move || fs::read_to_string(file)).await;
    matches!(in_file, Ok(Ok(text)) if text == now)
  }

  async fn save_only_here(&self) -> Result<(), String> {
    let versions = self.versions.lock().await;
    let text = versions.front().map_or("", |version| version.text.as_str());
    write(&self.file, text).map_err(|error| format!("{}: {error}", self.file.display()))
  }
}

impl Configs for Admin {
  fn now(&self) -> Version {
    lock(&self.now).clone()
  }

  fn prepare<'a>(&'a self, by: &'a Name, new: Version) -> Doing<'a, Answer> {
    Box::pin(async move {
      // Whoever waits here could be waited for by the other one.
      let Ok(_versions) = self.versions.try_lock() else {
        return Answer::Busy;
      };
      if self.is_promised_to_another(Some(by)) || new.number <= self.number() {
        return Answer::Busy;
      }
      *lock(&self.promised) = Some((by.clone(), Instant::now() + PROMISE));
      let tried = match self.parse(&new.text) {
        Ok(config) => self.gateway.try_out(config).await,
        Err(error) => Err(error),
      };
      match tried {
        Ok(()) => Answer::Done,
        Err(error) => {
          self.forget(by);
          Answer::No(error)
        }
      }
    })
  }

  fn take<'a>(&'a self, by: &'a Name, new: Version) -> Doing<'a, Result<(), String>> {
    Box::pin(async move {
      let mut versions = self.versions.lock().await;
      let taken = self.take_it(&mut versions, new).await;
      self.forget(by);
      taken
    })
  }

  fn forget(&self, by: &Name) {
    let mut promised = lock(&self.promised);
    if promised.as_ref().is_some_and(|(name, _)| name == by) {
      *promised = None;
    }
  }

  fn meet<'a>(&'a self, from: &'a Name, theirs: Version) -> Doing<'a, ()> {
    Box::pin(async move {
      let mut versions = self.versions.lock().await;
      if !theirs.wins_over(&lock(&self.now)) {
        return;
      }
      let number = theirs.number;
      if let Err(error) = self.take_it(&mut versions, theirs).await {
        let text = format!("config {number} of {from} can't be used here: {error}");
        let mut trouble = lock(&self.trouble);
        if *trouble != text {
          Level::Error.log(&text);
          *trouble = text;
        }
      }
    })
  }

  fn save_here(&self) -> Doing<'_, Result<(), String>> {
    Box::pin(self.save_only_here())
  }
}

pub fn age(version: &Version) -> Duration {
  Duration::from_millis(now().saturating_sub(version.at))
}

impl std::fmt::Display for Refused {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Config(reason) => f.write_str(reason),
      Self::Busy => f.write_str("another change is under way, try again in a moment"),
      Self::Outdated(number) => write!(f, "the config has changed, it is now number {number}"),
    }
  }
}

impl std::error::Error for Refused {}

fn read(file: &Path, name: &str) -> Result<(String, Config), String> {
  let wrong = |error: &dyn std::error::Error| format!("{}: {error}", file.display());
  let text = fs::read_to_string(file).map_err(|error| wrong(&error))?;
  let config = Config::parse_for(&text, name).map_err(|error| wrong(&error))?;
  Ok((text, config))
}

/// The file is the old one or the new one, never half of it, also when the power fails.
fn write(file: &Path, text: &str) -> io::Result<()> {
  // Through a link to the file it names.
  let file = fs::canonicalize(file)?;
  let mut name = file.file_name().unwrap_or_default().to_owned();
  name.push(".new");
  let new = file.with_file_name(name);
  let mut out = fs::File::create(&new)?;
  out.set_permissions(fs::metadata(&file)?.permissions())?;
  out.write_all(text.as_bytes())?;
  out.sync_all()?;
  fs::rename(&new, &file)
}
