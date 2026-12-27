//! What only some systems can do with files. `None` means that this one can't.

use std::fs::File;
use std::io;
use std::ops::Range;
use std::os::fd::AsFd;

#[cfg(target_os = "linux")]
use rustix::io::Errno;

/// So much is sent at once at most, so that others have their turn.
#[cfg(target_os = "linux")]
const MOST: u64 = 1024 * 1024;

/// Reads what is in the memory of the system. `Ok(None)`: the disk would have to be asked.
#[cfg(target_os = "linux")]
pub fn read_now(file: &File, start: u64, room: &mut [u8]) -> Option<io::Result<Option<usize>>> {
  let mut rooms = [io::IoSliceMut::new(room)];
  let flags = rustix::io::ReadWriteFlags::NOWAIT;
  match rustix::io::preadv2(file, &mut rooms, start, flags) {
    Ok(count) => Some(Ok(Some(count))),
    Err(Errno::AGAIN | Errno::INTR) => Some(Ok(None)),
    // Some file systems don't know the question.
    Err(Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL) => None,
    Err(error) => Some(Err(error.into())),
  }
}

#[cfg(not(target_os = "linux"))]
pub fn read_now(_: &File, _: u64, _: &mut [u8]) -> Option<io::Result<Option<usize>>> {
  None
}

#[cfg(target_os = "linux")]
pub fn send_file(socket: &impl AsFd, file: &File, part: &Range<u64>) -> Option<io::Result<u64>> {
  let length = part.end.saturating_sub(part.start).min(MOST);
  let length = usize::try_from(length).unwrap_or(usize::MAX);
  let mut place = part.start;
  match rustix::fs::sendfile(socket, file, Some(&mut place), length) {
    Ok(count) => Some(Ok(count as u64)),
    Err(Errno::NOSYS | Errno::INVAL) => None,
    Err(error) => Some(Err(error.into())),
  }
}

#[cfg(not(target_os = "linux"))]
pub fn send_file(_: &impl AsFd, _: &File, _: &Range<u64>) -> Option<io::Result<u64>> {
  None
}

/// Sends bytes and says that more will follow at once, so that they travel together.
#[cfg(target_os = "linux")]
pub fn send_first(socket: &impl AsFd, bytes: &[u8]) -> Option<io::Result<usize>> {
  use rustix::net::SendFlags;
  let flags = SendFlags::MORE | SendFlags::NOSIGNAL | SendFlags::DONTWAIT;
  Some(rustix::net::send(socket, bytes, flags).map_err(Into::into))
}

#[cfg(not(target_os = "linux"))]
pub fn send_first(_: &impl AsFd, _: &[u8]) -> Option<io::Result<usize>> {
  None
}

/// How many files the process may have open.
pub fn most_open() -> usize {
  let most = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
  most.map_or(usize::MAX, |most| {
    usize::try_from(most).unwrap_or(usize::MAX)
  })
}
