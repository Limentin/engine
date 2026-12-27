//! The threads that serve connections, one for each processor.
//!
//! A connection stays on one of them from its first byte to its last, and so does all that is done
//! for it. No thread has to wake another one, and what a request needs is still in the cache of its
//! processor. The threads of tokio's usual runtime take work from each other instead, which costs
//! more than it brings for work as short as passing on a request (`bench/README.md`).

mod buffer;
mod each;

use std::cell::Cell;
use std::future::pending;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use tokio::runtime::{Builder, Handle};
use tokio::task::JoinHandle;

pub use buffer::Buffer;
pub use each::{Apart, Each};

/// One of the threads.
pub struct Worker {
  number: usize,
  handle: Handle,
  connections: AtomicUsize,
}

/// A connection that a worker has. Dropping it says that it is over.
pub struct Load(&'static Worker);

impl Drop for Load {
  fn drop(&mut self) {
    self.0.connections.fetch_sub(1, Ordering::Relaxed);
  }
}

static COUNT: OnceLock<usize> = OnceLock::new();
static WORKERS: OnceLock<Vec<Worker>> = OnceLock::new();

thread_local! {
  static NUMBER: Cell<Option<usize>> = const { Cell::new(None) };
}

/// All of them. They start with the first call and stay until the process ends. There are fewer, or
/// none, if the system refuses more threads.
fn all() -> &'static [Worker] {
  WORKERS.get_or_init(|| (0..count()).map_while(start).collect())
}

/// How many there should be.
#[must_use]
pub fn count() -> usize {
  *COUNT.get_or_init(processors)
}

fn processors() -> usize {
  thread::available_parallelism().map_or(1, usize::from)
}

/// Says how many there should be, or one for each processor. It only counts before anybody has
/// asked: afterwards there is memory for each thread, and the number stays as it is.
pub fn decide(count: Option<usize>) {
  COUNT.get_or_init(|| count.unwrap_or_else(processors).max(1));
}

fn start(number: usize) -> Option<Worker> {
  let runtime = Builder::new_current_thread().enable_all().build().ok()?;
  let handle = runtime.handle().clone();
  let work = move || {
    NUMBER.set(Some(number));
    runtime.block_on(pending::<()>());
  };
  let name = format!("limentin-{number}");
  thread::Builder::new().name(name).spawn(work).ok()?;
  Some(Worker {
    number,
    handle,
    connections: AtomicUsize::new(0),
  })
}

/// Which worker this thread is. `None` on every other thread.
#[must_use]
pub fn number() -> Option<usize> {
  NUMBER.get()
}

/// The worker with the fewest connections: this one, if no other has fewer. `None` if there are no
/// workers, and then the runtime around the caller has to do.
#[must_use]
pub fn least_busy() -> Option<&'static Worker> {
  let me = number();
  let load = |worker: &&Worker| {
    let connections = worker.connections.load(Ordering::Relaxed);
    (connections, me != Some(worker.number))
  };
  all().iter().min_by_key(load)
}

/// This worker, unless it has much more to do than another one. To move work to another thread also
/// costs something.
#[must_use]
pub fn near() -> Option<&'static Worker> {
  let other = least_busy()?;
  let here = number().and_then(|number| all().get(number));
  let load = |worker: &Worker| worker.connections.load(Ordering::Relaxed);
  Some(
    here
      .filter(|here| load(here) <= 2 * load(other) + 8)
      .unwrap_or(other),
  )
}

/// The worker with this number, counted in a circle.
#[must_use]
pub fn at(number: usize) -> Option<&'static Worker> {
  all().get(number.checked_rem(all().len())?)
}

impl Worker {
  #[must_use]
  pub fn is_this_thread(&self) -> bool {
    number() == Some(self.number)
  }

  /// Counts one more connection, for as long as the result lives.
  #[must_use]
  pub fn load(&'static self) -> Load {
    self.connections.fetch_add(1, Ordering::Relaxed);
    Load(self)
  }

  /// Sockets and tasks that `make` makes belong to this worker.
  pub fn furnish<T>(&self, make: impl FnOnce() -> T) -> T {
    let _inside = self.handle.enter();
    make()
  }

  /// Runs a task there. Sockets belong to the runtime in which they were made, so the task has to
  /// make its own.
  pub fn spawn<F>(&self, task: F) -> JoinHandle<F::Output>
  where
    F: Future<Output: Send> + Send + 'static,
  {
    self.handle.spawn(task)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// All tests share the workers, so only one at a time may give them connections.
  static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

  #[tokio::test]
  async fn connections_go_to_the_least_busy_worker_and_stay_there() {
    let _alone = ALONE.lock().await;
    assert_eq!(number(), None);
    let mut loads = Vec::new();
    for _ in 0..count() * 3 {
      loads.push(least_busy().expect("a worker").load());
    }
    let busy = |worker: &Worker| worker.connections.load(Ordering::Relaxed);
    assert!(all().iter().all(|worker| busy(worker) == 3));
    loads.clear();
    assert!(all().iter().all(|worker| busy(worker) == 0));
    for worker in all() {
      let there = worker.spawn(async {
        tokio::task::yield_now().await;
        number()
      });
      assert_eq!(there.await.expect("a number"), Some(worker.number));
    }
  }

  #[tokio::test]
  async fn a_worker_keeps_its_connections_unless_it_has_far_too_many() {
    let _alone = ALONE.lock().await;
    if count() < 2 {
      return;
    }
    let first = at(0).expect("a worker");
    assert!(std::ptr::eq(at(count()).expect("a worker"), first));
    let near_first = || async { near().is_some_and(Worker::is_this_thread) };
    let mut loads: Vec<Load> = (0..8).map(|_| first.load()).collect();
    assert!(first.spawn(near_first()).await.expect("an answer"));
    loads.extend((0..100).map(|_| first.load()));
    assert!(!first.spawn(near_first()).await.expect("an answer"));
  }

  #[tokio::test]
  async fn a_worker_prefers_itself() {
    let _alone = ALONE.lock().await;
    let last = all().last().expect("a worker");
    let chosen = last.spawn(async { least_busy().is_some_and(Worker::is_this_thread) });
    assert!(chosen.await.expect("an answer"));
  }
}
