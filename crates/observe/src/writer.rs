use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use limentin_base::{QuietLog, Utc, log};
use limentin_config::LogTarget;

/// Lines that may wait. When the disk is slower than the requests, lines are lost, not requests.
const WAITING: usize = 10_000;
/// Lines are written together, at the latest after this time or when there are this many. Waking
/// a thread for each one would cost more than everything else about it.
const PAUSE: Duration = Duration::from_millis(200);
const MANY: usize = 1000;

/// Writes lines somewhere, on a thread of its own.
pub struct Writer {
  shared: Arc<Shared>,
  thread: Mutex<Option<thread::JoinHandle<()>>>,
}

#[derive(Default)]
struct Shared {
  waiting: Mutex<Waiting>,
  wake: Condvar,
  lost: AtomicU64,
}

#[derive(Default)]
struct Waiting {
  lines: Vec<String>,
  is_over: bool,
}

enum Target {
  Console,
  File(PathBuf, BufWriter<File>, (u64, u64)),
  Syslog(UdpSocket, SocketAddr),
  SyslogSocket(UnixDatagram, PathBuf),
}

impl Writer {
  /// # Errors
  /// When the file or the socket can't be opened.
  pub fn open(to: &LogTarget) -> Result<Self, String> {
    let mut target = Target::open(to)?;
    let shared = Arc::<Shared>::default();
    let theirs = Arc::clone(&shared);
    let thread = thread::Builder::new()
      .name("access-log".to_owned())
      .spawn(move || write_all(&theirs, &mut target))
      .map_err(|error| error.to_string())?;
    Ok(Self {
      shared,
      thread: Mutex::new(Some(thread)),
    })
  }

  pub fn write(&self, line: String) {
    let mut waiting = self.shared.lock();
    if waiting.is_over || waiting.lines.len() >= WAITING {
      self.shared.lost.fetch_add(1, Ordering::Relaxed);
      return;
    }
    waiting.lines.push(line);
    let is_many = waiting.lines.len() == MANY;
    drop(waiting);
    if is_many {
      self.shared.wake.notify_one();
    }
  }

  /// Lines that found no room.
  #[must_use]
  pub fn lost(&self) -> u64 {
    self.shared.lost.load(Ordering::Relaxed)
  }

  /// Writes what is still waiting.
  pub fn finish(&self) {
    self.shared.lock().is_over = true;
    self.shared.wake.notify_one();
    let mut thread = self.thread.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(thread) = thread.take() {
      let _ = thread.join();
    }
  }
}

impl Shared {
  fn lock(&self) -> MutexGuard<'_, Waiting> {
    self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// Fills `lines`, which has to be empty. Returns whether these are the last ones.
  fn take(&self, lines: &mut Vec<String>) -> bool {
    let is_quiet = |waiting: &mut Waiting| !waiting.is_over && waiting.lines.len() < MANY;
    let waited = self
      .wake
      .wait_timeout_while(self.lock(), PAUSE, is_quiet)
      .unwrap_or_else(PoisonError::into_inner);
    let mut waiting = waited.0;
    std::mem::swap(&mut waiting.lines, lines);
    waiting.is_over
  }
}

fn write_all(shared: &Shared, target: &mut Target) {
  let quiet = QuietLog::default();
  let mut lines = Vec::new();
  loop {
    let is_over = shared.take(&mut lines);
    let mut result = target.follow();
    for line in lines.drain(..) {
      result = result.and(target.write(&line));
    }
    if let Err(error) = result.and_then(|()| target.flush()) {
      quiet.log(&format!("access log: {error}"));
    }
    if is_over {
      return;
    }
  }
}

fn open(path: &Path) -> Result<(BufWriter<File>, (u64, u64)), String> {
  let wrong = |error: std::io::Error| format!("{}: {error}", path.display());
  let mut options = OpenOptions::new();
  options.append(true).create(true).mode(0o640);
  let file = options.open(path).map_err(wrong)?;
  let about = file.metadata().map_err(wrong)?;
  Ok((
    BufWriter::with_capacity(64 * 1024, file),
    (about.dev(), about.ino()),
  ))
}

impl Target {
  fn open(to: &LogTarget) -> Result<Self, String> {
    Ok(match to {
      LogTarget::Console => Self::Console,
      LogTarget::File(path) => {
        let (file, id) = open(path)?;
        Self::File(path.clone(), file, id)
      }
      LogTarget::Syslog(address) => {
        let any = if address.is_ipv4() {
          "0.0.0.0:0"
        } else {
          "[::]:0"
        };
        let socket = UdpSocket::bind(any).map_err(|error| error.to_string())?;
        Self::Syslog(socket, *address)
      }
      LogTarget::SyslogSocket(path) => {
        let socket = UnixDatagram::unbound().map_err(|error| error.to_string())?;
        Self::SyslogSocket(socket, path.clone())
      }
    })
  }

  fn write(&mut self, line: &str) -> Result<(), String> {
    let result = match self {
      Self::Console => {
        log(line);
        Ok(())
      }
      Self::File(_, file, _) => writeln!(file, "{line}"),
      Self::Syslog(socket, address) => {
        // RFC 5424. 134 is "local0" with "informational".
        let time = Utc::now().stamp();
        let id = std::process::id();
        let message = format!("<134>1 {time} - limentin {id} access - {line}");
        socket.send_to(message.as_bytes(), *address).map(|_| ())
      }
      Self::SyslogSocket(socket, path) => {
        let message = format!("<134>limentin[{}]: {line}", std::process::id());
        socket.send_to(message.as_bytes(), path).map(|_| ())
      }
    };
    result.map_err(|error| error.to_string())
  }

  /// Starts a new file when the old one was moved away, as `logrotate` does.
  fn follow(&mut self) -> Result<(), String> {
    if let Self::File(path, file, id) = self {
      let now = std::fs::metadata(&*path).ok();
      if now.map(|about| (about.dev(), about.ino())) != Some(*id) {
        (*file, *id) = open(path)?;
      }
    }
    Ok(())
  }

  fn flush(&mut self) -> Result<(), String> {
    match self {
      Self::File(_, file, _) => file.flush().map_err(|error| error.to_string()),
      _ => Ok(()),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn starts_a_new_file_when_the_old_one_is_moved() {
    let path = std::env::temp_dir().join(format!("limentin-log-{}", std::process::id()));
    let old = path.with_extension("old");
    let writer = Writer::open(&LogTarget::File(path.clone())).expect("a file");
    writer.write("one".to_owned());
    thread::sleep(PAUSE * 2);
    std::fs::rename(&path, &old).expect("a move");
    writer.write("two".to_owned());
    writer.finish();
    writer.write("three".to_owned());
    assert_eq!(writer.lost(), 1);
    for (path, text) in [(&old, "one\n"), (&path, "two\n")] {
      assert_eq!(std::fs::read_to_string(path).expect("a file"), text);
      let _ = std::fs::remove_file(path);
    }
  }

  #[test]
  fn speaks_syslog() {
    let server = UdpSocket::bind("127.0.0.1:0").expect("a port");
    let address = server.local_addr().expect("an address");
    let writer = Writer::open(&LogTarget::Syslog(address)).expect("a socket");
    writer.write("hello".to_owned());
    let mut buffer = [0; 200];
    let (length, _) = server.recv_from(&mut buffer).expect("a message");
    let message = String::from_utf8_lossy(&buffer[..length]);
    assert!(message.starts_with("<134>1 20") && message.ends_with(" access - hello"));
  }
}
