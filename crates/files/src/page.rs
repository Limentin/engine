//! Files that are open, with all that an answer says about them.

use std::fs::File;
use std::io::{self, Read};
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use cap_std::fs::{Dir, MetadataExt};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use limentin_config::{Coding, Compression};
use limentin_request::{Piece, fit_to_request};

use crate::system;

/// Files up to this size are read when they are opened. It costs less to copy so little for each
/// client than to ask the system for it.
const SMALL: u64 = 16 * 1024;
/// Files up to this size are read as a whole when somebody wants their bytes, because TLS has to
/// encrypt them. They stay in memory for as long as the file is remembered.
const MEDIUM: u64 = 256 * 1024;
/// How many bytes of files we have in memory, in all folders together.
const MOST_BYTES: u64 = 128 * 1024 * 1024;
/// So much of the start of a larger file is read when it is opened, so that the system has it in
/// its memory.
const START: u64 = 1024 * 1024;
/// How long we take that for granted.
const START_STAYS: Duration = Duration::from_secs(2);

/// How many larger files are open, in all folders together.
static OPEN: AtomicUsize = AtomicUsize::new(0);
/// How many bytes of files are in memory.
static IN_MEMORY: AtomicU64 = AtomicU64::new(0);

pub fn open_files() -> usize {
  OPEN.load(Ordering::Relaxed)
}

pub fn is_memory_full() -> bool {
  IN_MEMORY.load(Ordering::Relaxed) > MOST_BYTES
}

#[derive(Debug)]
enum Content {
  Memory(Bytes),
  File(File),
}

/// Tells a file and its content apart from all others: device, number, length, and when the content
/// and anything about the file changed.
pub type Identity = (u64, u64, u64, (i64, i64), (i64, i64));

/// One file, as it was when it was opened.
#[derive(Debug)]
pub struct OpenFile {
  content: Content,
  /// The bytes of a larger file, once somebody wanted them.
  copy: OnceLock<Bytes>,
  length: u64,
  identity: Identity,
  /// What an answer says about all of it, without its length.
  headers: HeaderMap,
  /// The same with its length, for most requests.
  whole: Vec<(HeaderName, HeaderValue)>,
  since: Instant,
}

/// What reading without waiting has brought.
#[derive(Debug, Eq, PartialEq)]
pub enum Now {
  Read(usize),
  /// The disk has to be asked, which only a thread for that may do.
  HasToWait,
}

fn ends_early() -> io::Error {
  io::Error::new(io::ErrorKind::UnexpectedEof, "the file has become shorter")
}

/// The same as in NGINX for files with a whole second, as they come out of archives. Then clients
/// needn't load them again after a move. The rest of the second tells quick changes apart.
fn mark(since: Duration, length: u64) -> String {
  match since.subsec_nanos() {
    0 => format!("\"{:x}-{length:x}\"", since.as_secs()),
    rest => format!("\"{:x}.{rest:x}-{length:x}\"", since.as_secs()),
  }
}

/// Dates before 1970 can't be written, and a file from the future was changed now.
fn whole_second(time: SystemTime) -> SystemTime {
  let since = time.min(SystemTime::now()).duration_since(UNIX_EPOCH);
  UNIX_EPOCH + Duration::from_secs(since.unwrap_or_default().as_secs())
}

impl OpenFile {
  /// Opens a file and reads its start, so a thread for that has to call it.
  pub fn open(dir: &Dir, name: &Path, mut headers: HeaderMap) -> io::Result<Self> {
    let opened = dir.open(name)?;
    // Of the file that is open, whatever has its name now.
    let about = opened.metadata()?;
    let (length, changed) = (about.len(), about.modified()?.into_std());
    let since = changed.duration_since(UNIX_EPOCH).unwrap_or_default();
    let identity = (
      about.dev(),
      about.ino(),
      length,
      (about.mtime(), about.mtime_nsec()),
      (about.ctime(), about.ctime_nsec()),
    );
    if let Ok(tag) = HeaderValue::from_str(&mark(since, length)) {
      headers.insert(header::ETAG, tag);
    }
    let changed = whole_second(changed);
    if let Ok(changed) = HeaderValue::from_str(&httpdate::fmt_http_date(changed)) {
      headers.insert(header::LAST_MODIFIED, changed);
    }
    let mut all = headers.clone();
    let _ = fit_to_request(&HeaderMap::new(), &mut all, length, 0);
    let whole = all.iter();
    let whole = whole.map(|(name, value)| (name.clone(), value.clone()));
    let whole = whole.collect();
    let mut file = opened.into_std();
    let content = if length <= SMALL {
      let mut bytes = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
      Read::by_ref(&mut file)
        .take(length)
        .read_to_end(&mut bytes)?;
      if bytes.len() as u64 != length {
        return Err(ends_early());
      }
      IN_MEMORY.fetch_add(length, Ordering::Relaxed);
      Content::Memory(bytes.into())
    } else {
      OPEN.fetch_add(1, Ordering::Relaxed);
      Content::File(file)
    };
    let one = Self {
      content,
      copy: OnceLock::new(),
      length,
      identity,
      headers,
      whole,
      since: Instant::now(),
    };
    one.fetch(0..length.min(START))?;
    Ok(one)
  }

  /// A copy that we made ourselves. Whoever answers with it knows what to say about it.
  pub fn of_bytes(bytes: Bytes) -> Self {
    let length = bytes.len() as u64;
    IN_MEMORY.fetch_add(length, Ordering::Relaxed);
    Self {
      content: Content::Memory(bytes),
      copy: OnceLock::new(),
      length,
      identity: Identity::default(),
      headers: HeaderMap::new(),
      whole: Vec::new(),
      since: Instant::now(),
    }
  }

  pub fn identity(&self) -> Identity {
    self.identity
  }

  /// What an answer with all of it says.
  #[must_use]
  pub fn whole(&self) -> &[(HeaderName, HeaderValue)] {
    &self.whole
  }

  #[must_use]
  pub fn length(&self) -> u64 {
    self.length
  }

  /// What a client gets that may want only a part of it, or nothing if it has it already. `mark`
  /// stands between several parts.
  #[must_use]
  pub fn fit(&self, asked: &HeaderMap, mark: u64) -> (StatusCode, HeaderMap, Vec<Piece>) {
    let mut headers = self.headers.clone();
    let (status, pieces) = fit_to_request(asked, &mut headers, self.length, mark);
    (status, headers, pieces)
  }

  /// Whether it is so small that it always is in our own memory.
  #[must_use]
  pub fn is_small(&self) -> bool {
    matches!(self.content, Content::Memory(_))
  }

  /// These bytes, if they are in our own memory.
  #[must_use]
  pub fn in_memory(&self, part: &Range<u64>) -> Option<Bytes> {
    let bytes = match &self.content {
      Content::Memory(bytes) => bytes,
      Content::File(_) => self.copy.get()?,
    };
    let start = usize::try_from(part.start).ok()?;
    let end = usize::try_from(part.end).ok()?;
    (start <= end && end <= bytes.len()).then(|| bytes.slice(start..end))
  }

  /// The same, and a file that isn't too large comes into our memory now if nobody has to wait for
  /// the disk.
  #[must_use]
  pub fn to_memory(&self, part: &Range<u64>) -> Option<Bytes> {
    if matches!(self.content, Content::File(_)) && self.copy.get().is_none() {
      if self.length > MEDIUM || is_memory_full() {
        return None;
      }
      let mut bytes = vec![0; usize::try_from(self.length).ok()?];
      match self.read_now(0, &mut bytes) {
        Ok(Now::Read(count)) if count == bytes.len() => {}
        _ => return None,
      }
      if self.copy.set(bytes.into()).is_ok() {
        IN_MEMORY.fetch_add(self.length, Ordering::Relaxed);
      }
    }
    self.in_memory(part)
  }

  /// Whether this part was read just now.
  fn was_read(&self, part: &Range<u64>) -> bool {
    part.end <= START && self.since.elapsed() < START_STAYS
  }

  /// Reads into `room` what the system has in its memory.
  ///
  /// # Errors
  /// When the file can't be read, or there is nothing at this place any more.
  pub fn read_now(&self, start: u64, room: &mut [u8]) -> io::Result<Now> {
    let end = start.saturating_add(room.len() as u64);
    if let Some(bytes) = self.in_memory(&(start..end)) {
      room.copy_from_slice(&bytes);
      return Ok(Now::Read(room.len()));
    }
    let Content::File(file) = &self.content else {
      return Err(ends_early());
    };
    let count = match system::read_now(file, start, room) {
      Some(count) => count?,
      // This system can't say what it has in its memory.
      None if self.was_read(&(start..end)) => Some(file.read_at(room, start)?),
      None => return Ok(Now::HasToWait),
    };
    match count {
      Some(0) if !room.is_empty() => Err(ends_early()),
      Some(count) => Ok(Now::Read(count)),
      None => Ok(Now::HasToWait),
    }
  }

  /// Whether the system most likely has this part in its memory, so that sending it doesn't wait
  /// for the disk.
  #[must_use]
  pub fn is_near(&self, part: &Range<u64>) -> bool {
    let Content::File(file) = &self.content else {
      return true;
    };
    let is_there = |place| {
      let there = system::read_now(file, place, &mut [0]);
      // An error will show again when somebody reads.
      there.is_some_and(|count| !matches!(count, Ok(None)))
    };
    self.was_read(part) || (is_there(part.start) && is_there(part.end.saturating_sub(1)))
  }

  /// Reads a part so that the system has it in its memory. It may wait for the disk.
  ///
  /// # Errors
  /// When the file can't be read.
  pub fn fetch(&self, part: Range<u64>) -> io::Result<()> {
    let Content::File(file) = &self.content else {
      return Ok(());
    };
    let mut room = vec![0; 128 * 1024];
    let mut place = part.start;
    while place < part.end {
      match file.read_at(&mut room, place)? {
        0 => break,
        count => place += count as u64,
      }
    }
    Ok(())
  }

  /// Reads a part. It may wait for the disk.
  ///
  /// # Errors
  /// Also when the file has become shorter. The client then sees that something is missing.
  pub fn read(&self, part: &Range<u64>) -> io::Result<Bytes> {
    if let Some(bytes) = self.in_memory(part) {
      return Ok(bytes);
    }
    let Content::File(file) = &self.content else {
      return Err(ends_early());
    };
    let length = part.end.saturating_sub(part.start);
    let mut bytes = vec![0; usize::try_from(length).map_err(io::Error::other)?];
    file.read_exact_at(&mut bytes, part.start)?;
    Ok(bytes.into())
  }

  /// Lets the system send the start of a part, without a copy on the way. It says how much it took.
  /// `None`: this system can't do that, or the file is in our memory.
  #[cfg(unix)]
  pub fn send_to(
    &self,
    socket: &impl std::os::fd::AsFd,
    part: &Range<u64>,
  ) -> Option<io::Result<u64>> {
    let Content::File(file) = &self.content else {
      return None;
    };
    let sent = system::send_file(socket, file, part)?;
    Some(match sent {
      Ok(0) if !part.is_empty() => Err(ends_early()),
      other => other,
    })
  }
}

impl Drop for OpenFile {
  fn drop(&mut self) {
    let is_file = matches!(self.content, Content::File(_));
    if is_file {
      OPEN.fetch_sub(1, Ordering::Relaxed);
    }
    if !is_file || self.copy.get().is_some() {
      IN_MEMORY.fetch_sub(self.length, Ordering::Relaxed);
    }
  }
}

/// What is at a path: a file, and packed copies of it.
#[derive(Debug)]
pub struct Page {
  pub plain: Arc<OpenFile>,
  pub packed: Vec<(Coding, Arc<OpenFile>)>,
  /// The copies that the gateway has made, with their level: one for each coding.
  made: [OnceLock<(u8, Arc<OpenFile>)>; 3],
}

/// The place of a coding in [`Page::made`].
fn place(coding: Coding) -> usize {
  match coding {
    Coding::Gzip => 0,
    Coding::Brotli => 1,
    Coding::Zstd => 2,
  }
}

impl Page {
  pub fn new(plain: Arc<OpenFile>, packed: Vec<(Coding, Arc<OpenFile>)>) -> Self {
    Self {
      plain,
      packed,
      made: Default::default(),
    }
  }

  /// The copy that this page already knows.
  #[must_use]
  pub fn made(&self, coding: Coding, level: u8) -> Option<Arc<OpenFile>> {
    let (its_level, copy) = self.made.get(place(coding))?.get()?;
    (*its_level == level).then(|| Arc::clone(copy))
  }

  pub fn keep(&self, coding: Coding, level: u8, copy: &Arc<OpenFile>) {
    if let Some(made) = self.made.get(place(coding)) {
      // The first one stays.
      let _ = made.set((level, Arc::clone(copy)));
    }
  }

  /// Whether an answer with it would be packed on its way to some client.
  #[must_use]
  pub fn is_to_be_packed(&self, compression: &Compression) -> bool {
    let kind = self.plain.headers.get(header::CONTENT_TYPE);
    let kind = kind.and_then(|kind| kind.to_str().ok()).unwrap_or_default();
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let mut types = compression.types.iter();
    self.plain.length >= compression.min_bytes && types.any(|one| one.eq_ignore_ascii_case(kind))
  }

  /// The copy that a client likes best. `choose` picks the way to pack.
  pub fn choose(&self, choose: impl FnOnce(&[Coding]) -> Option<Coding>) -> &Arc<OpenFile> {
    if self.packed.is_empty() {
      return &self.plain;
    }
    let offered: Vec<Coding> = self.packed.iter().map(|(coding, _)| *coding).collect();
    let chosen = choose(&offered);
    let mut packed = self.packed.iter();
    let found = packed.find(|(coding, _)| Some(*coding) == chosen);
    found.map_or(&self.plain, |(_, file)| file)
  }
}

#[cfg(test)]
pub mod tests {
  use std::path::PathBuf;

  use cap_std::ambient_authority;

  use super::*;

  /// A folder that goes when the test is over.
  pub struct Temporary(pub PathBuf);

  impl Temporary {
    pub fn new(name: &str) -> Self {
      let name = format!("limentin-files-{name}-{}", std::process::id());
      let folder = std::env::temp_dir().join(name);
      std::fs::create_dir_all(&folder).expect("a folder");
      Self(folder)
    }

    pub fn put(&self, name: &str, content: &[u8]) {
      std::fs::write(self.0.join(name), content).expect("a file");
    }

    fn open(&self, name: &str) -> OpenFile {
      let dir = Dir::open_ambient_dir(&self.0, ambient_authority()).expect("a folder");
      OpenFile::open(&dir, Path::new(name), HeaderMap::new()).expect("a file")
    }
  }

  impl Drop for Temporary {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }

  fn long() -> Vec<u8> {
    (0..3_000_000_u32)
      .map(|number| number.to_le_bytes()[1])
      .collect()
  }

  #[test]
  fn a_mark_changes_with_time_and_length() {
    assert_eq!(mark(Duration::from_secs(255), 16), "\"ff-10\"");
    assert_eq!(mark(Duration::new(255, 10), 16), "\"ff.a-10\"");
  }

  #[test]
  fn small_files_are_in_memory_and_large_ones_stay_open() {
    let folder = Temporary::new("sizes");
    let content = long();
    folder.put("small", b"hello");
    folder.put("large", &content);
    let small = folder.open("small");
    assert_eq!(small.in_memory(&(1..3)).as_deref(), Some(&b"el"[..]));
    assert_eq!(small.in_memory(&(1..6)), None);
    let large = folder.open("large");
    assert_eq!(large.in_memory(&(0..1)), None);
    for part in [0..10, 1_048_570..1_048_590, 2_999_990..3_000_000] {
      assert!(large.is_near(&part) || large.fetch(part.clone()).is_ok());
      let wanted = content.get(part.start as usize..part.end as usize);
      let read = large.read(&part).expect("bytes");
      assert_eq!(Some(&*read), wanted);
    }
    assert_eq!(large.to_memory(&(0..10)), None);
    folder.put("medium", &content[..100_000]);
    let medium = folder.open("medium");
    assert_eq!(medium.in_memory(&(5..9)), None);
    if medium.is_near(&(0..100_000)) {
      let bytes = medium.to_memory(&(5..9)).expect("bytes");
      assert_eq!(*bytes, content[5..9]);
      assert_eq!(medium.in_memory(&(5..9)), Some(bytes));
    }
    let mut room = [0; 100];
    let read = large.read_now(5, &mut room).expect("bytes");
    assert_eq!(read, Now::Read(100));
    assert_eq!(content.get(5..105), Some(&room[..]));
  }

  #[test]
  fn a_file_that_has_become_shorter_is_an_error_and_not_a_short_answer() {
    let folder = Temporary::new("shorter");
    folder.put("a", &long());
    let file = folder.open("a");
    folder.put("a", b"short");
    let part = 100_000..200_000;
    assert!(file.read(&part).is_err());
    assert!(file.read_now(part.start, &mut [0; 10]).is_err());
    let (one, _other) = std::os::unix::net::UnixStream::pair().expect("a pair");
    assert!(file.send_to(&one, &part).is_none_or(|sent| sent.is_err()));
  }

  #[test]
  fn the_whole_file_says_the_same_as_a_request_without_wishes() {
    let folder = Temporary::new("whole");
    folder.put("a", b"hello");
    let file = folder.open("a");
    let (status, headers, pieces) = file.fit(&HeaderMap::new(), 0);
    assert_eq!((status, pieces), (StatusCode::OK, vec![Piece::Part(0..5)]));
    assert_eq!(HeaderMap::from_iter(file.whole().to_vec()), headers);
    assert_eq!(headers[header::CONTENT_LENGTH], "5");
  }
}
