use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use limentin_base::log;
use limentin_config::Config;
use limentin_proxy::{Gateway, Status};
use tokio::sync::Mutex;

/// How many configs to remember.
const HISTORY: usize = 50;

/// Applies configs one after the other and remembers them.
pub struct Admin {
  gateway: Arc<Gateway>,
  file: PathBuf,
  versions: Mutex<VecDeque<Version>>,
}

/// A config that was in use.
#[derive(Clone, Debug)]
pub struct Version {
  pub number: u64,
  /// Where it came from.
  pub from: String,
  pub at: SystemTime,
  pub text: String,
}

/// Why a change didn't happen.
#[derive(Debug, Eq, PartialEq)]
pub enum Refused {
  /// The config is wrong, or can't be applied.
  Config(String),
  /// Somebody else changed it first.
  Outdated(u64),
}

/// A change that did.
#[derive(Debug, Eq, PartialEq)]
pub struct Applied {
  pub version: u64,
  /// What only a restart can change.
  pub notes: Vec<String>,
}

impl Admin {
  /// Starts the gateway with the config of a file.
  ///
  /// # Errors
  /// Says what is wrong with the file, or what the gateway can't open.
  pub async fn start(file: PathBuf) -> Result<Arc<Self>, String> {
    let (text, config) = read(&file)?;
    let gateway = Gateway::start(config).await?;
    let first = Version {
      number: 1,
      from: "file".to_owned(),
      at: SystemTime::now(),
      text,
    };
    Ok(Arc::new(Self {
      gateway,
      file,
      versions: Mutex::new(VecDeque::from([first])),
    }))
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

  /// Newest first.
  pub(crate) async fn history(&self) -> Vec<Version> {
    self.versions.lock().await.iter().cloned().collect()
  }

  /// Makes a new config out of the current one and applies it.
  pub(crate) async fn change(
    &self,
    from: &str,
    expected: Option<u64>,
    change: impl FnOnce(&str) -> Result<String, String>,
  ) -> Result<Applied, Refused> {
    let mut versions = self.versions.lock().await;
    let (number, text) = versions
      .front()
      .map(|version| (version.number, version.text.as_str()))
      .unwrap_or_default();
    if expected.is_some_and(|expected| expected != number) {
      return Err(Refused::Outdated(number));
    }
    let text = change(text).map_err(Refused::Config)?;
    let config = Config::parse(&text).map_err(|error| Refused::Config(error.to_string()))?;
    let notes = self.gateway.apply(config).await.map_err(Refused::Config)?;
    let version = number + 1;
    versions.push_front(Version {
      number: version,
      from: from.to_owned(),
      at: SystemTime::now(),
      text,
    });
    versions.truncate(HISTORY);
    log(&format!("config {version} is in use, from: {from}"));
    for note in &notes {
      log(note);
    }
    Ok(Applied { version, notes })
  }

  pub(crate) async fn return_to(&self, number: u64) -> Result<Applied, Refused> {
    let old = self
      .history()
      .await
      .into_iter()
      .find(|version| version.number == number)
      .ok_or_else(|| Refused::Config(format!("config {number} is not remembered")))?;
    self
      .change(&format!("config {number}"), None, |_| Ok(old.text))
      .await
  }

  /// Reads the file again. If it can't be used, the gateway goes on as before.
  ///
  /// # Errors
  /// Says what is wrong with the file.
  pub async fn reload(&self) -> Result<Applied, Refused> {
    let (text, _) = read(&self.file).map_err(Refused::Config)?;
    self.change("file", None, |_| Ok(text)).await
  }

  /// Writes the current config into the file, so that the next start uses it.
  pub(crate) async fn save(&self) -> Result<(), String> {
    let versions = self.versions.lock().await;
    let text = versions.front().map_or("", |version| version.text.as_str());
    write(&self.file, text).map_err(|error| format!("{}: {error}", self.file.display()))
  }
}

impl Version {
  pub fn age(&self) -> Duration {
    self.at.elapsed().unwrap_or_default()
  }
}

impl std::fmt::Display for Refused {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Config(reason) => f.write_str(reason),
      Self::Outdated(number) => write!(f, "the config has changed, it is now number {number}"),
    }
  }
}

impl std::error::Error for Refused {}

fn read(file: &Path) -> Result<(String, Config), String> {
  let wrong = |error: &dyn std::error::Error| format!("{}: {error}", file.display());
  let text = fs::read_to_string(file).map_err(|error| wrong(&error))?;
  let config = Config::parse(&text).map_err(|error| wrong(&error))?;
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
