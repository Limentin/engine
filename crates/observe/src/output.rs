//! Where the lines of a log end up. It opens, packs and writes, on whatever thread it is called.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use limentin_base::{Level, QuietLog, Utc};
use limentin_config::{LogTarget, Way, Writing};

/// A file gets what waits for it when there is this much, even if it isn't time yet.
const ENOUGH: usize = 64 * 1024;
/// How often somebody looks whether a file was moved away.
const LOOK: Duration = Duration::from_millis(200);
/// Clients can choose names of files when a log has `${host}` in its name, so there is a limit for
/// different ones in a day, and one for those that are open.
const MOST_NAMES: usize = 1000;
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const MOST_OPEN: usize = 100;
const IDLE: Duration = Duration::from_secs(60);

pub struct Line {
  pub text: String,
  pub level: Level,
  /// Only for logs whose file depends on the request.
  pub file: Option<String>,
}

pub struct Output {
  target: Target,
  labels: Labels,
  lost: Arc<AtomicU64>,
  quiet: QuietLog,
}

struct Labels {
  facility: u8,
  tag: String,
}

enum Target {
  Console(Vec<u8>),
  File(Packed, LogFile),
  Files(Packed, Files),
  Syslog(UdpSocket, SocketAddr),
  SyslogSocket(UnixDatagram, PathBuf),
}

/// How much files are packed.
type Packed = Option<u32>;

struct LogFile {
  path: PathBuf,
  file: File,
  /// Which file it is, whatever its name is now.
  id: (u64, u64),
  looked: Instant,
  waiting: Vec<u8>,
  lines: u64,
  /// When the first of these lines came.
  since: Instant,
}

#[derive(Default)]
struct Files {
  open: HashMap<String, LogFile>,
  /// When each name was there last.
  names: HashMap<String, Instant>,
}

impl Output {
  /// # Errors
  /// When the file or the socket can't be opened.
  pub fn open(to: &LogTarget, writing: &Writing, lost: Arc<AtomicU64>) -> Result<Self, String> {
    let packed = match writing.way {
      Way::Thread { gzip, .. } => gzip,
      Way::AtOnce => None,
    };
    let target = match to {
      LogTarget::Console => Target::Console(Vec::new()),
      LogTarget::File(path) => Target::File(packed, LogFile::open(path)?),
      LogTarget::Files(_) => Target::Files(packed, Files::default()),
      LogTarget::Syslog(address) => {
        let any = if address.is_ipv4() {
          "0.0.0.0:0"
        } else {
          "[::]:0"
        };
        let socket = UdpSocket::bind(any).map_err(|error| error.to_string())?;
        Target::Syslog(socket, *address)
      }
      LogTarget::SyslogSocket(path) => {
        let socket = UnixDatagram::unbound().map_err(|error| error.to_string())?;
        Target::SyslogSocket(socket, path.clone())
      }
    };
    Ok(Self {
      target,
      labels: Labels {
        facility: writing.facility,
        tag: writing.tag.clone(),
      },
      lost,
      quiet: QuietLog::default(),
    })
  }

  /// Takes a line. It may wait for [`Self::flush`].
  pub fn add(&mut self, line: &Line, now: Instant) {
    let result = match &mut self.target {
      Target::Console(waiting) => {
        add_line(waiting, &line.text);
        match waiting.len() >= ENOUGH {
          true => write_console(waiting),
          false => Ok(()),
        }
      }
      Target::File(packed, file) => file.add(&line.text, *packed, now),
      Target::Files(packed, files) => {
        let name = line.file.as_deref().unwrap_or_default();
        let file = files.get(name, *packed, now);
        file.and_then(|file| file.add(&line.text, *packed, now))
      }
      Target::Syslog(socket, address) => {
        // RFC 5424.
        let (time, id) = (Utc::now().stamp(), std::process::id());
        let (number, tag) = (self.labels.number(line.level), &self.labels.tag);
        let message = format!("<{number}>1 {time} - {tag} {id} - - {}", line.text);
        let sent = socket.send_to(message.as_bytes(), *address);
        sent.map(drop).map_err(|error| (1, error.to_string()))
      }
      Target::SyslogSocket(socket, path) => {
        let (number, tag) = (self.labels.number(line.level), &self.labels.tag);
        let message = format!("<{number}>{tag}[{}]: {}", std::process::id(), line.text);
        let sent = socket.send_to(message.as_bytes(), &*path);
        sent.map(drop).map_err(|error| (1, error.to_string()))
      }
    };
    self.tell(result);
  }

  /// Writes the lines that have waited for so long.
  pub fn flush(&mut self, longest: Duration, now: Instant) {
    let is_due = |file: &LogFile| file.lines > 0 && now.duration_since(file.since) >= longest;
    match &mut self.target {
      Target::Console(waiting) => {
        let result = write_console(waiting);
        self.tell(result);
      }
      Target::File(packed, file) if is_due(file) => {
        let result = file.write(*packed, now);
        self.tell(result);
      }
      Target::Files(packed, files) => {
        let due = files.open.values_mut().filter(|file| is_due(file));
        let results: Vec<_> = due.map(|file| file.write(*packed, now)).collect();
        files.close_idle(now);
        for result in results {
          self.tell(result);
        }
      }
      _ => {}
    }
  }

  /// Whether lines still wait for [`Self::flush`].
  pub fn has_waiting(&self) -> bool {
    match &self.target {
      Target::File(_, file) => file.lines > 0,
      // Those that nobody uses have to be closed.
      Target::Files(_, files) => !files.open.is_empty(),
      _ => false,
    }
  }

  /// It goes past the logs, because this may be the one for errors.
  fn tell(&self, result: Written) {
    if let Err((lines, error)) = result {
      self.lost.fetch_add(lines, Ordering::Relaxed);
      self
        .quiet
        .log_at_once(&format!("a log can't be written: {error}"));
    }
  }
}

/// Otherwise the number of lines that are lost, and why.
type Written = Result<(), (u64, String)>;

impl Labels {
  fn number(&self, level: Level) -> u16 {
    u16::from(self.facility) * 8 + u16::from(level.severity())
  }
}

fn add_line(waiting: &mut Vec<u8>, line: &str) {
  waiting.extend_from_slice(line.as_bytes());
  waiting.push(b'\n');
}

/// When nobody reads the error output, there is nobody to tell.
fn write_console(waiting: &mut Vec<u8>) -> Written {
  if !waiting.is_empty() {
    let _ = std::io::stderr().write_all(waiting);
    waiting.clear();
  }
  Ok(())
}

fn pack(text: &[u8], level: u32) -> std::io::Result<Vec<u8>> {
  let mut packer = GzEncoder::new(Vec::new(), Compression::new(level));
  packer.write_all(text)?;
  packer.finish()
}

fn open(path: &Path) -> Result<(File, (u64, u64)), String> {
  let wrong = |error: std::io::Error| format!("{}: {error}", path.display());
  let mut options = OpenOptions::new();
  options.append(true).create(true).mode(0o640);
  let file = options.open(path).map_err(wrong)?;
  let about = file.metadata().map_err(wrong)?;
  Ok((file, (about.dev(), about.ino())))
}

impl LogFile {
  fn open(path: &Path) -> Result<Self, String> {
    let (file, id) = open(path)?;
    let now = Instant::now();
    Ok(Self {
      path: path.to_owned(),
      file,
      id,
      looked: now,
      waiting: Vec::new(),
      lines: 0,
      since: now,
    })
  }

  fn add(&mut self, line: &str, packed: Packed, now: Instant) -> Written {
    if self.lines == 0 {
      self.since = now;
    }
    self.lines += 1;
    add_line(&mut self.waiting, line);
    match self.waiting.len() >= ENOUGH {
      true => self.write(packed, now),
      false => Ok(()),
    }
  }

  fn write(&mut self, packed: Packed, now: Instant) -> Written {
    let lines = std::mem::take(&mut self.lines);
    let mut result = self.follow(now);
    if result.is_ok() {
      let written = match packed {
        // Each time a whole piece, so that the file can be read at any time.
        Some(level) => pack(&self.waiting, level).and_then(|packed| self.file.write_all(&packed)),
        None => self.file.write_all(&self.waiting),
      };
      result = written.map_err(|error| format!("{}: {error}", self.path.display()));
    }
    self.waiting.clear();
    result.map_err(|error| (lines, error))
  }

  /// Starts a new file when the old one was moved away, as `logrotate` does.
  fn follow(&mut self, now: Instant) -> Result<(), String> {
    if now.duration_since(self.looked) < LOOK {
      return Ok(());
    }
    let there = std::fs::metadata(&self.path).ok();
    if there.map(|about| (about.dev(), about.ino())) != Some(self.id) {
      (self.file, self.id) = open(&self.path)?;
    }
    self.looked = now;
    Ok(())
  }
}

impl Files {
  /// Otherwise the number of lines that are lost, and why.
  fn get(
    &mut self,
    name: &str,
    packed: Packed,
    now: Instant,
  ) -> Result<&mut LogFile, (u64, String)> {
    let wrong = |error: String| (1, error);
    if !self.open.contains_key(name) {
      if !self.names.contains_key(name) && self.names.len() >= MOST_NAMES {
        self.names.retain(|_, last| now.duration_since(*last) < DAY);
        if self.names.len() >= MOST_NAMES {
          return Err(wrong(format!(
            "{name}: there were {MOST_NAMES} files with other names today, and more are not made"
          )));
        }
      }
      if self.open.len() >= MOST_OPEN {
        let closed = self.close_oldest(packed, now);
        // The new line has no file yet.
        closed.map_err(|(lines, error)| (lines + 1, error))?;
      }
      let file = LogFile::open(Path::new(name)).map_err(wrong)?;
      self.open.insert(name.to_owned(), file);
    }
    match self.names.get_mut(name) {
      Some(last) => *last = now,
      None => drop(self.names.insert(name.to_owned(), now)),
    }
    let file = self.open.get_mut(name);
    file.ok_or_else(|| wrong(format!("{name}: it was closed")))
  }

  fn close_oldest(&mut self, packed: Packed, now: Instant) -> Written {
    let last = |name: &String| self.names.get(name).copied();
    let oldest = self.open.keys().min_by_key(|name| last(name)).cloned();
    match oldest.and_then(|name| self.open.remove(&name)) {
      Some(mut file) if file.lines > 0 => file.write(packed, now),
      _ => Ok(()),
    }
  }

  fn close_idle(&mut self, now: Instant) {
    let names = &self.names;
    self.open.retain(|name, file| {
      let last = names.get(name);
      file.lines > 0 || last.is_some_and(|last| now.duration_since(*last) < IDLE)
    });
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn strangers_cannot_make_any_number_of_files() {
    let folder = std::env::temp_dir().join(format!("limentin-files-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    let mut files = Files::default();
    let start = Instant::now();
    let name = |number: usize| folder.join(number.to_string()).display().to_string();
    for number in 0..MOST_NAMES {
      let now = start + Duration::from_millis(u64::try_from(number).expect("a small number"));
      let file = files.get(&name(number), None, now).expect("a file");
      file.add("x", None, now).expect("room");
    }
    assert_eq!(files.open.len(), MOST_OPEN);
    assert!(files.get(&name(MOST_NAMES), None, start).is_err());
    assert!(files.get(&name(0), None, start).is_ok(), "it is known");
    let later = start + DAY * 2;
    assert!(files.get(&name(MOST_NAMES), None, later).is_ok());
    let text = std::fs::read_to_string(name(0)).expect("it was written before it was closed");
    assert_eq!(text, "x\n");
    let _ = std::fs::remove_dir_all(folder);
  }
}
