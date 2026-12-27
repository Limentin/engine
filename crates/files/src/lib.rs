//! Serves the files of a folder, and never one outside of it.

mod body;
mod find;
mod kept;
mod listing;
mod made;
mod page;
mod system;

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use cap_std::ambient_authority;
use cap_std::fs::Dir;
use http::{HeaderMap, Method, Response, header};
use limentin_config::{Coding, Files as Config};
use tokio::task::spawn_blocking;

use find::At;
use kept::Kept;
use made::Made;

pub use body::FileBody;
pub use kept::Look;
pub use made::Pack;
pub use page::{Now, OpenFile, Page};
pub use system::send_first;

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
  kept: Kept,
  made: Made,
}

impl Folder {
  /// # Errors
  /// When there is no such folder, or nobody may read it.
  pub fn new(path: &Path) -> Result<Self, String> {
    let folder = Self {
      path: path.to_owned(),
      open: Mutex::new(None),
      kept: Kept::default(),
      made: Made::default(),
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

  /// What this thread knows about a path, which is as in the address and below the folder.
  #[must_use]
  pub fn remember(&self, config: &Arc<Config>, path: &str) -> Option<Look> {
    self.kept.get(config, path)
  }

  /// Looks at the disk. Threads of their own do that, because it may be slow. `None`: it is neither a
  /// file nor nothing, and [`Folder::answer`] knows what to do.
  pub async fn look(self: &Arc<Self>, config: &Arc<Config>, path: &str) -> Option<Look> {
    match self.find(config, path).await {
      At::File(page) => Some(Look::File(page)),
      At::Nothing => Some(Look::Nothing),
      _ => None,
    }
  }

  /// A packed copy of a file. It is made when somebody asks for it for the first time.
  ///
  /// # Errors
  /// When the file can't be read or there is no memory.
  pub async fn packed(
    &self,
    page: &Page,
    coding: Coding,
    level: u8,
    pack: Pack,
  ) -> io::Result<Arc<OpenFile>> {
    self.made.get(page, coding, level, pack).await
  }

  /// Closes what nobody has asked for lately. Somebody has to call it from time to time.
  pub fn tidy(&self) {
    self.kept.tidy();
    self.made.tidy();
  }

  async fn find(self: &Arc<Self>, config: &Arc<Config>, path: &str) -> At {
    let (folder, options, wanted) = (Arc::clone(self), Arc::clone(config), path.to_owned());
    let found = spawn_blocking(move || match folder.dir() {
      Ok(dir) => find::look(&options, &dir, &wanted),
      Err(error) => At::Trouble(error),
    });
    let found = found
      .await
      .unwrap_or_else(|error| At::Trouble(error.to_string()));
    match &found {
      At::File(page) => self.kept.put(config, path, &Look::File(Arc::clone(page))),
      At::Nothing => self.kept.put(config, path, &Look::Nothing),
      _ => {}
    }
    found
  }

  pub async fn answer(self: Arc<Self>, config: Arc<Config>, question: Question) -> Found {
    let at = match self.remember(&config, &question.path) {
      Some(Look::File(page)) => At::File(page),
      Some(Look::Nothing) => At::Nothing,
      None => self.find(&config, &question.path).await,
    };
    let place = match at {
      At::File(page) => return Found::Answer(send(&page, &question)),
      At::Nothing => return Found::Nothing,
      At::Script(name) => return Found::Script(name),
      At::Trouble(error) => return Found::Trouble(error),
      // A rule may have taken the slash away.
      At::Folder if !question.shown_path.ends_with('/') => {
        return Found::Answer(find::go_to_folder(&question));
      }
      At::Folder => return self.inside(&config, question).await,
      At::List(place) => place,
    };
    let hidden = config.hidden;
    let list = spawn_blocking(move || {
      let list = find::list(&*self.dir()?, &place, hidden, &question);
      list.map_err(|error| format!("{}{}: {error}", self.path.display(), question.path))
    });
    match list.await {
      Ok(Ok(answer)) => Found::Answer(answer),
      Ok(Err(error)) => Found::Trouble(error),
      Err(error) => Found::Trouble(error.to_string()),
    }
  }

  /// The same as if the path had its slash.
  async fn inside(self: Arc<Self>, config: &Arc<Config>, mut question: Question) -> Found {
    question.path.push('/');
    Box::pin(self.answer(Arc::clone(config), question)).await
  }
}

fn send(page: &Page, question: &Question) -> Response<FileBody> {
  let file = page.choose(|offered| (question.choose)(&question.headers, offered));
  let (status, headers, pieces) = file.fit(&question.headers, question.mark);
  let body = if question.method == Method::HEAD {
    let length = headers.get(header::CONTENT_LENGTH);
    let length = length.and_then(|length| length.to_str().ok()?.parse().ok());
    FileBody::unread(length.unwrap_or(0))
  } else {
    FileBody::of_file(Arc::clone(file), pieces)
  };
  let mut answer = Response::new(body);
  *answer.status_mut() = status;
  *answer.headers_mut() = headers;
  answer
}
