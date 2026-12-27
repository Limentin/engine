//! What every request changes, once for each thread. When two processors write to the same memory
//! in turns, each has to fetch it from the other one, and that costs more than the change itself.

use std::ops::Deref;

/// Something with memory of its own: nothing else is fetched together with it. Processors fetch 64
/// bytes at a time, and most of them the next 64 too.
#[derive(Debug, Default)]
#[repr(align(128))]
pub struct Apart<T>(pub T);

impl<T> Deref for Apart<T> {
  type Target = T;

  fn deref(&self) -> &T {
    &self.0
  }
}

/// One `T` for each worker, and one for all other threads together.
#[derive(Debug)]
pub struct Each<T> {
  others: Apart<T>,
  workers: Vec<Apart<T>>,
}

impl<T: Default> Default for Each<T> {
  fn default() -> Self {
    Self::new(T::default)
  }
}

impl<T> Each<T> {
  pub fn new(mut make: impl FnMut() -> T) -> Self {
    Self {
      others: Apart(make()),
      workers: (0..crate::count()).map(|_| Apart(make())).collect(),
    }
  }

  /// The one of this thread.
  pub fn mine(&self) -> &T {
    let mine = crate::number().and_then(|number| self.workers.get(number));
    mine.unwrap_or(&self.others)
  }

  pub fn all(&self) -> impl Iterator<Item = &T> {
    let all = std::iter::once(&self.others).chain(&self.workers);
    all.map(|one| &one.0)
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use super::*;

  #[tokio::test]
  async fn each_worker_has_its_own_one() {
    let each: Arc<Each<AtomicUsize>> = Arc::default();
    each.mine().fetch_add(1, Ordering::Relaxed);
    for number in 0..crate::count() {
      let each = Arc::clone(&each);
      let add = async move { each.mine().fetch_add(10, Ordering::Relaxed) };
      let worker = crate::at(number).expect("a worker");
      assert_eq!(worker.spawn(add).await.expect("an end"), 0);
    }
    let sum: usize = each.all().map(|one| one.load(Ordering::Relaxed)).sum();
    assert_eq!(sum, 1 + 10 * crate::count());
  }
}
