//! One file for each connection with all that happened to it, in the qlog format. Tools such as
//! qvis draw it.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use quinn::{QlogConfig, QlogStream};

/// Debugging must not fill the disk. After these, a restart writes new ones.
const MOST_FILES: usize = 1000;
const LARGEST_FILE: usize = 16 * 1024 * 1024;

/// Counts the files of one gateway.
#[derive(Clone, Default)]
pub struct Traces(Arc<AtomicUsize>);

impl Traces {
  /// A new file in this folder, if there may be one.
  pub(crate) fn open(&self, folder: &PathBuf, id: &str) -> Option<QlogStream> {
    if self.0.fetch_add(1, Ordering::Relaxed) >= MOST_FILES {
      self.0.fetch_sub(1, Ordering::Relaxed);
      return None;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let name = format!("{}-{id}.sqlog", now.as_millis());
    std::fs::create_dir_all(folder).ok()?;
    let file = File::create_new(folder.join(name)).ok()?;
    let mut config = QlogConfig::default();
    config.title(Some("Limentin".to_owned()));
    config.writer(Box::new(Capped {
      file: BufWriter::new(file),
      left: LARGEST_FILE,
    }));
    config.into_stream()
  }
}

/// Forgets what comes after the limit.
struct Capped {
  file: BufWriter<File>,
  left: usize,
}

impl Write for Capped {
  fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
    if let Some(left) = self.left.checked_sub(bytes.len()) {
      self.left = left;
      self.file.write_all(bytes)?;
    } else {
      self.left = 0;
    }
    Ok(bytes.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    self.file.flush()
  }
}
