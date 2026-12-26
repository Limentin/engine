use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

type Stamp = Option<(SystemTime, u64)>;

/// Something of the config, with the files that it was made from.
pub struct Part<T, C> {
  pub it: Arc<T>,
  /// They go on when the rest is made again.
  pub counts: Arc<C>,
  files: Vec<(PathBuf, Stamp)>,
}

impl<T, C> Clone for Part<T, C> {
  fn clone(&self) -> Self {
    Self {
      it: Arc::clone(&self.it),
      counts: Arc::clone(&self.counts),
      files: self.files.clone(),
    }
  }
}

fn stamp(file: &Path) -> Stamp {
  let about = std::fs::metadata(file).ok()?;
  Some((about.modified().ok()?, about.len()))
}

impl<T, C: Default> Part<T, C> {
  /// Keeps the one from before if nothing is new.
  ///
  /// # Errors
  /// Those of `make`.
  pub fn load<'a>(
    before: Option<&Self>,
    is_same: impl FnOnce(&T) -> bool,
    files: impl IntoIterator<Item = &'a PathBuf>,
    make: impl FnOnce(Option<&T>) -> Result<T, String>,
  ) -> Result<Self, String> {
    // Before they are read. A change in between is noticed later.
    let files = files.into_iter().map(|file| (file.clone(), stamp(file)));
    let files: Vec<_> = files.collect();
    if let Some(before) = before
      && before.files == files
      && is_same(&before.it)
    {
      return Ok(before.clone());
    }
    Ok(Self {
      it: Arc::new(make(before.map(|before| &*before.it))?),
      counts: before
        .map(|before| Arc::clone(&before.counts))
        .unwrap_or_default(),
      files,
    })
  }

  #[must_use]
  pub fn has_new_files(&self) -> bool {
    self.files.iter().any(|(file, then)| stamp(file) != *then)
  }
}
