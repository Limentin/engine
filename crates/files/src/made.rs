//! Packed copies that the gateway has made itself. All threads share them, so a file is packed once
//! and not for each client.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use limentin_config::Coding;
use tokio::sync::OnceCell;
use tokio::task::spawn_blocking;

use crate::page::{Identity, OpenFile, Page, is_memory_full};

/// How long a copy stays that nobody asks for. To make it again may take a second for the hardest
/// levels.
const UNUSED: Duration = Duration::from_secs(10 * 60);
const MOST: usize = 4096;

/// Packs a text with this coding and level.
pub type Pack = fn(&[u8], Coding, u8) -> io::Result<Vec<u8>>;

type Key = (Identity, Coding, u8);

#[derive(Debug)]
struct Slot {
  copy: Arc<OnceCell<Arc<OpenFile>>>,
  used: Instant,
}

#[derive(Debug, Default)]
pub struct Made(Mutex<HashMap<Key, Slot>>);

impl Made {
  fn lock(&self) -> MutexGuard<'_, HashMap<Key, Slot>> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// The place for a copy. While somebody makes it, the others wait there.
  fn slot(&self, key: Key) -> Arc<OnceCell<Arc<OpenFile>>> {
    let mut slots = self.lock();
    let used = Instant::now();
    if let Some(slot) = slots.get_mut(&key) {
      slot.used = used;
      return Arc::clone(&slot.copy);
    }
    let copy = Arc::default();
    if slots.len() < MOST && !is_memory_full() {
      let copy = Arc::clone(&copy);
      slots.insert(key, Slot { copy, used });
    }
    copy
  }

  pub async fn get(
    &self,
    page: &Page,
    coding: Coding,
    level: u8,
    pack: Pack,
  ) -> io::Result<Arc<OpenFile>> {
    if let Some(copy) = page.made(coding, level) {
      return Ok(copy);
    }
    let slot = self.slot((page.plain.identity(), coding, level));
    let copy = slot.get_or_try_init(|| async {
      let plain = Arc::clone(&page.plain);
      let work = spawn_blocking(move || {
        let text = plain.read(&(0..plain.length()))?;
        pack(&text, coding, level).map(|packed| Arc::new(OpenFile::of_bytes(packed.into())))
      });
      work.await?
    });
    let copy = Arc::clone(copy.await?);
    page.keep(coding, level, &copy);
    Ok(copy)
  }

  /// Forgets what nobody has asked for lately.
  pub fn tidy(&self) {
    self.lock().retain(|_, slot| slot.used.elapsed() < UNUSED);
  }
}

#[cfg(test)]
mod tests {
  use std::path::Path;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use cap_std::ambient_authority;
  use cap_std::fs::Dir;
  use http::HeaderMap;

  use super::*;
  use crate::page::tests::Temporary;

  static PACKED: AtomicUsize = AtomicUsize::new(0);

  fn pack(text: &[u8], _: Coding, level: u8) -> io::Result<Vec<u8>> {
    PACKED.fetch_add(1, Ordering::Relaxed);
    Ok([text, &[level]].concat())
  }

  #[tokio::test]
  async fn a_file_is_packed_again_only_when_it_has_changed() {
    let folder = Temporary::new("made");
    let page = |content: &[u8]| {
      folder.put("a", content);
      look(&folder)
    };
    fn look(folder: &Temporary) -> Page {
      let dir = Dir::open_ambient_dir(&folder.0, ambient_authority()).expect("a folder");
      let file = OpenFile::open(&dir, Path::new("a"), HeaderMap::new()).expect("a file");
      Page::new(Arc::new(file), Vec::new())
    }
    let made = Made::default();
    let first = page(b"hello");
    for page in [&first, &first, &look(&folder)] {
      let copy = made.get(page, Coding::Gzip, 5, pack).await.expect("a copy");
      let bytes = copy.in_memory(&(0..copy.length())).expect("bytes");
      assert_eq!(&*bytes, b"hello\x05");
    }
    assert_eq!(PACKED.load(Ordering::Relaxed), 1);
    for (page, coding, level) in [
      (&first, Coding::Gzip, 6),
      (&first, Coding::Zstd, 5),
      (&page(b"hello there"), Coding::Gzip, 5),
    ] {
      made.get(page, coding, level, pack).await.expect("a copy");
    }
    assert_eq!(PACKED.load(Ordering::Relaxed), 4);
    made.tidy();
    assert_eq!(made.lock().len(), 4);
  }
}
