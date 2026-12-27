use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use limentin_config::{LogTarget, Way, Writing};

use crate::output::{Line, Output};

/// A thread that has lines collects more for so long, or until there are this many. Waking it for
/// each one would cost more than everything else about it.
const PAUSE: Duration = Duration::from_millis(200);
const MANY: usize = 1000;

/// Writes lines somewhere, on a thread of its own unless the config wants everybody to wait.
pub struct Writer {
  how: How,
  lost: Arc<AtomicU64>,
}

enum How {
  AtOnce(Mutex<Output>),
  Thread {
    shared: Arc<Shared>,
    /// The most lines that wait.
    queue: usize,
    thread: Mutex<Option<thread::JoinHandle<()>>>,
  },
}

#[derive(Default)]
struct Shared {
  waiting: Mutex<Waiting>,
  wake: Condvar,
}

#[derive(Default)]
struct Waiting {
  lines: Vec<Line>,
  /// The thread has nothing to do until somebody wakes it.
  is_asleep: bool,
  is_over: bool,
}

impl Writer {
  /// # Errors
  /// When the file or the socket can't be opened.
  pub fn open(to: &LogTarget, writing: &Writing) -> Result<Self, String> {
    let lost = Arc::<AtomicU64>::default();
    let output = Output::open(to, writing, Arc::clone(&lost))?;
    let how = match writing.way {
      Way::AtOnce => How::AtOnce(Mutex::new(output)),
      Way::Thread { queue, flush, .. } => {
        let shared = Arc::<Shared>::default();
        let theirs = Arc::clone(&shared);
        let many = MANY.min(queue.div_ceil(2));
        let thread = thread::Builder::new()
          .name("log".to_owned())
          .spawn(move || write_all(&theirs, output, many, flush))
          .map_err(|error| error.to_string())?;
        How::Thread {
          shared,
          queue,
          thread: Mutex::new(Some(thread)),
        }
      }
    };
    Ok(Self { how, lost })
  }

  pub fn write(&self, line: Line) {
    match &self.how {
      How::AtOnce(output) => {
        let mut output = output.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        output.add(&line, now);
        output.flush(Duration::ZERO, now);
      }
      How::Thread { shared, queue, .. } => {
        let mut waiting = shared.lock();
        if waiting.is_over || waiting.lines.len() >= *queue {
          drop(waiting);
          self.lost.fetch_add(1, Ordering::Relaxed);
          return;
        }
        waiting.lines.push(line);
        let is_many = waiting.lines.len() == MANY.min(queue.div_ceil(2));
        let was_asleep = std::mem::take(&mut waiting.is_asleep);
        drop(waiting);
        if is_many || was_asleep {
          shared.wake.notify_one();
        }
      }
    }
  }

  /// Lines that found no room, or that could not be written.
  #[must_use]
  pub fn lost(&self) -> u64 {
    self.lost.load(Ordering::Relaxed)
  }

  /// Writes what is still waiting.
  pub fn finish(&self) {
    if let How::Thread { shared, thread, .. } = &self.how {
      shared.end();
      let mut thread = thread.lock().unwrap_or_else(PoisonError::into_inner);
      if let Some(thread) = thread.take() {
        let _ = thread.join();
      }
    }
  }
}

/// A config without this log is in use now. The thread writes what it has and ends.
impl Drop for Writer {
  fn drop(&mut self) {
    if let How::Thread { shared, .. } = &self.how {
      shared.end();
    }
  }
}

impl Shared {
  fn lock(&self) -> MutexGuard<'_, Waiting> {
    self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
  }

  fn end(&self) {
    self.lock().is_over = true;
    self.wake.notify_one();
  }

  /// Fills `lines`, which has to be empty. Returns whether these are the last ones.
  fn take(&self, lines: &mut Vec<Line>, many: usize, pause: Duration, may_sleep: bool) -> bool {
    let mut waiting = self.lock();
    if may_sleep && waiting.lines.is_empty() && !waiting.is_over {
      waiting.is_asleep = true;
      let is_asleep = |waiting: &mut Waiting| waiting.is_asleep && !waiting.is_over;
      let woken = self.wake.wait_while(waiting, is_asleep);
      waiting = woken.unwrap_or_else(PoisonError::into_inner);
    }
    let is_quiet = |waiting: &mut Waiting| !waiting.is_over && waiting.lines.len() < many;
    let waited = self.wake.wait_timeout_while(waiting, pause, is_quiet);
    let mut waiting = waited.unwrap_or_else(PoisonError::into_inner).0;
    std::mem::swap(&mut waiting.lines, lines);
    waiting.is_over
  }
}

fn write_all(shared: &Shared, mut output: Output, many: usize, flush: Duration) {
  let mut lines = Vec::new();
  // Collecting them has already taken this much of their time.
  let pause = PAUSE.min(flush);
  let longest = flush.saturating_sub(pause);
  loop {
    let is_over = shared.take(&mut lines, many, pause, !output.has_waiting());
    let now = Instant::now();
    for line in lines.drain(..) {
      output.add(&line, now);
    }
    output.flush(if is_over { Duration::ZERO } else { longest }, now);
    if is_over {
      return;
    }
  }
}

#[cfg(test)]
mod tests {
  use std::io::Read;
  use std::net::UdpSocket;
  use std::path::PathBuf;

  use flate2::read::MultiGzDecoder;
  use limentin_base::Level;

  use super::*;

  const THREAD: Way = Way::Thread {
    queue: 100,
    flush: PAUSE,
    gzip: None,
  };

  fn writing(way: Way) -> Writing {
    Writing {
      way,
      facility: 16,
      tag: "limentin".to_owned(),
    }
  }

  fn line(text: &str) -> Line {
    Line {
      text: text.to_owned(),
      level: Level::Info,
      file: None,
    }
  }

  fn place(test: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("limentin-log-{}-{test}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
  }

  #[test]
  fn starts_a_new_file_when_the_old_one_is_moved() {
    for (test, way) in [("thread", THREAD), ("at-once", Way::AtOnce)] {
      let path = place(test);
      let old = path.with_extension("old");
      let writer = Writer::open(&LogTarget::File(path.clone()), &writing(way)).expect("a file");
      writer.write(line("one"));
      thread::sleep(PAUSE * 2);
      std::fs::rename(&path, &old).expect("a move");
      writer.write(line("two"));
      writer.finish();
      for (path, text) in [(&old, "one\n"), (&path, "two\n")] {
        assert_eq!(std::fs::read_to_string(path).expect("a file"), text);
        let _ = std::fs::remove_file(path);
      }
    }
  }

  #[test]
  fn at_once_means_that_the_line_is_there_when_write_returns() {
    let path = place("now");
    let writer = Writer::open(&LogTarget::File(path.clone()), &writing(Way::AtOnce));
    let writer = writer.expect("a file");
    for number in 1..=3 {
      writer.write(line("x"));
      let text = std::fs::read_to_string(&path).expect("a file");
      assert_eq!(text.lines().count(), number);
    }
    let _ = std::fs::remove_file(path);
  }

  #[test]
  fn a_full_queue_loses_lines_and_counts_them() {
    let path = place("full");
    let way = Way::Thread {
      queue: 2,
      flush: Duration::from_secs(60),
      gzip: None,
    };
    let writer = Writer::open(&LogTarget::File(path.clone()), &writing(way)).expect("a file");
    if let How::Thread { shared, .. } = &writer.how {
      // The thread can't take any while somebody else has them.
      let mut waiting = shared.lock();
      waiting.lines.extend([line("a"), line("b")]);
      waiting.is_over = true;
    }
    writer.write(line("c"));
    assert_eq!(writer.lost(), 1);
    writer.finish();
    assert_eq!(std::fs::read_to_string(&path).expect("a file"), "a\nb\n");
    let _ = std::fs::remove_file(path);
  }

  #[test]
  fn a_log_that_is_gone_from_the_config_still_gets_its_last_lines() {
    let path = place("gone");
    let writer = Writer::open(&LogTarget::File(path.clone()), &writing(THREAD)).expect("a file");
    writer.write(line("last"));
    drop(writer);
    let start = Instant::now();
    while std::fs::read_to_string(&path).expect("a file") != "last\n" {
      assert!(start.elapsed() < Duration::from_secs(5));
      thread::sleep(Duration::from_millis(5));
    }
    let _ = std::fs::remove_file(path);
  }

  #[test]
  fn a_packed_file_can_be_read_while_it_grows() {
    let path = place("packed");
    let way = Way::Thread {
      queue: 100_000,
      flush: PAUSE,
      gzip: Some(1),
    };
    let writer = Writer::open(&LogTarget::File(path.clone()), &writing(way)).expect("a file");
    let read = || {
      let file = std::fs::File::open(&path).expect("a file");
      let mut text = String::new();
      let read = MultiGzDecoder::new(file).read_to_string(&mut text);
      read.expect("whole pieces");
      text.lines().count()
    };
    writer.write(line("first"));
    thread::sleep(PAUSE * 3);
    assert_eq!(read(), 1);
    let long = "a line like many others ".repeat(10);
    for _ in 0..5000 {
      writer.write(line(&long));
    }
    writer.finish();
    assert_eq!((read(), writer.lost()), (5001, 0));
    let size = std::fs::metadata(&path).expect("a file").len();
    assert!(size < 100_000, "{size}");
    let _ = std::fs::remove_file(path);
  }

  #[test]
  fn speaks_syslog() {
    let server = UdpSocket::bind("127.0.0.1:0").expect("a port");
    let address = server.local_addr().expect("an address");
    let how = Writing {
      way: THREAD,
      facility: 23,
      tag: "edge".to_owned(),
    };
    let writer = Writer::open(&LogTarget::Syslog(address), &how).expect("a socket");
    let level = Level::Error;
    writer.write(Line {
      level,
      ..line("hello")
    });
    let mut buffer = [0; 200];
    let (length, _) = server.recv_from(&mut buffer).expect("a message");
    let message = String::from_utf8_lossy(&buffer[..length]);
    // 23 * 8 + 3.
    let is_right = message.starts_with("<187>1 20") && message.ends_with(" - - hello");
    assert!(is_right && message.contains(" edge "), "{message}");
  }
}
