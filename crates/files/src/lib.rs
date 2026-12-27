//! Serves the files of a folder, and never one outside of it.

mod body;
mod find;
mod listing;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use cap_std::ambient_authority;
use cap_std::fs::Dir;
use http::{HeaderMap, Method, Response};
use limentin_config::{Coding, Files as Config};
use tokio::task::spawn_blocking;

pub use body::FileBody;

/// How long a folder stays open. A new version of a website often takes the place of the old one by
/// a new link or a new folder with the same name, and that has to be noticed.
const FOLDER: Duration = Duration::from_secs(1);

/// What a client asks for.
pub struct Question {
  pub method: Method,
  /// As in the address, still encoded, below the folder.
  pub path: String,
  /// Where the client is, if it has to go to the same path with a slash at its end.
  pub shown_path: String,
  pub query: Option<String>,
  pub headers: HeaderMap,
  /// Picks the way to pack that the client likes best.
  pub choose: fn(&HeaderMap, &[Coding]) -> Option<Coding>,
  /// Stands between several parts of a file: a random number.
  pub mark: u64,
}

pub enum Found {
  Answer(Response<FileBody>),
  /// There is nothing at this path that may be seen.
  Nothing,
  /// A folder whose index is this script, which the gateway can't run itself.
  Script(String),
  /// Something is there, but the gateway can't read it. The text is for its log.
  Trouble(String),
}

/// One folder that is served.
pub struct Folder {
  path: PathBuf,
  open: Mutex<Option<(Instant, Arc<Dir>)>>,
}

impl Folder {
  /// # Errors
  /// When there is no such folder, or nobody may read it.
  pub fn new(path: &Path) -> Result<Self, String> {
    let folder = Self {
      path: path.to_owned(),
      open: Mutex::new(None),
    };
    folder.dir()?;
    Ok(folder)
  }

  fn dir(&self) -> Result<Arc<Dir>, String> {
    let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((since, dir)) = &*open
      && since.elapsed() < FOLDER
    {
      return Ok(Arc::clone(dir));
    }
    let dir = Dir::open_ambient_dir(&self.path, ambient_authority());
    let dir = Arc::new(dir.map_err(|error| format!("{}: {error}", self.path.display()))?);
    *open = Some((Instant::now(), Arc::clone(&dir)));
    Ok(dir)
  }

  /// Files are read by threads of their own, because a disk may be slow.
  pub async fn answer(self: Arc<Self>, config: Arc<Config>, question: Question) -> Found {
    let found = spawn_blocking(move || match self.dir() {
      Ok(dir) => find::answer(&config, &dir, &question),
      Err(error) => Found::Trouble(error),
    });
    found
      .await
      .unwrap_or_else(|error| Found::Trouble(error.to_string()))
  }
}
