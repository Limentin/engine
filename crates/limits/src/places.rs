use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Room for client connections. More of them wait.
pub struct Places {
  semaphore: Arc<Semaphore>,
  size: Mutex<usize>,
  refused: AtomicU64,
}

impl Places {
  #[must_use]
  pub fn new(size: usize) -> Self {
    let size = size.min(Semaphore::MAX_PERMITS);
    Self {
      semaphore: Arc::new(Semaphore::new(size)),
      size: Mutex::new(size),
      refused: AtomicU64::new(0),
    }
  }

  /// Counts somebody who found no place.
  pub fn refuse(&self) {
    self.refused.fetch_add(1, Ordering::Relaxed);
  }

  #[must_use]
  pub fn refused(&self) -> u64 {
    self.refused.load(Ordering::Relaxed)
  }

  /// Fewer places only count once enough connections have ended. None is cut.
  pub fn resize(&self, size: usize) {
    let new = size.min(Semaphore::MAX_PERMITS);
    let mut size = self.size.lock().unwrap_or_else(PoisonError::into_inner);
    let old = std::mem::replace(&mut *size, new);
    drop(size);
    if new >= old {
      self.semaphore.add_permits(new - old);
    } else if let Ok(gone) = u32::try_from(old - new) {
      let semaphore = Arc::clone(&self.semaphore);
      tokio::spawn(async move {
        if let Ok(gone) = semaphore.acquire_many_owned(gone).await {
          gone.forget();
        }
      });
    }
  }

  /// Waits for one.
  pub async fn take(&self) -> Option<OwnedSemaphorePermit> {
    Arc::clone(&self.semaphore).acquire_owned().await.ok()
  }

  #[must_use]
  pub fn try_take(&self) -> Option<OwnedSemaphorePermit> {
    Arc::clone(&self.semaphore).try_acquire_owned().ok()
  }
}
