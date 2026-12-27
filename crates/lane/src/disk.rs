//! Files on their way to the client.

use std::io;
use std::ops::Range;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use http::{HeaderMap, HeaderValue, Method, header};
use limentin_config::Coding;
use limentin_files::{Now, OpenFile, Page, send_first};
use limentin_http::{choose_coding, pack_all};
use limentin_request::Piece;
use limentin_workers::Buffer;
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::task::spawn_blocking;

use crate::Client;
use crate::answer::{Framing, Head};
use crate::ask::finish;
use crate::facts::collect;
use crate::io::Clock;
use crate::rules::Visit;
use crate::visit::{Done, LONGEST_PACKED, Trip};
use crate::way::Way;

/// So much is read at once when it isn't in the memory of the system.
const CHUNK: u64 = 256 * 1024;
/// So much is handed to the system before we look again whether it has the rest in its memory.
const HANDED: u64 = 1024 * 1024;

/// Whether the client wants only a part, or nothing if it has the file already.
fn is_wish(name: &str) -> bool {
  let start = name.get(..3).unwrap_or_default();
  start.eq_ignore_ascii_case("if-") || name.eq_ignore_ascii_case("range")
}

/// The headers of the request, with what rules made of them.
fn wishes(visit: &Visit<'_>) -> HeaderMap {
  let mut all = collect(visit.known.headers, visit.left);
  for (name, value) in &visit.own {
    if let Ok(value) = HeaderValue::from_str(value) {
      all.append(name, value);
    }
  }
  all
}

impl<'a> Trip<'a> {
  /// The packed copy of a file, if it has to be packed.
  async fn copy_of(
    &self,
    page: &Page,
    packing: Option<(Coding, u8)>,
  ) -> io::Result<Option<Arc<OpenFile>>> {
    let (Some((coding, level)), Some(files)) =
      (packing, self.route.and_then(|one| one.files.as_ref()))
    else {
      return Ok(None);
    };
    if let Some(copy) = page.made(coding, level) {
      return Ok(Some(copy));
    }
    let folder = self.rooms.folder(&files.folder);
    let folder = folder.ok_or(io::ErrorKind::NotFound)?;
    folder.packed(page, coding, level, pack_all).await.map(Some)
  }

  /// Answers with a file.
  pub async fn send_page<W: Way>(
    &self,
    visit: &mut Visit<'a>,
    client: &mut Client<'_, W>,
    page: &Page,
  ) -> Done {
    let file = page.choose(|offered| choose_coding(&wishes(visit), offered));
    let sent = visit.known.headers.iter().map(|header| header.name);
    let own = visit.own.iter().map(|(name, _)| name.as_str());
    let (status, headers, pieces) = if sent.chain(own).any(is_wish) {
      let (status, headers, pieces) = file.fit(&wishes(visit), fastrand::u64(..));
      let headers = headers.iter();
      let headers = headers.map(|(name, value)| (name.clone(), value.clone()));
      (status, headers.collect(), pieces)
    } else {
      let all = vec![Piece::Part(0..file.length())];
      (http::StatusCode::OK, file.whole().to_vec(), all)
    };
    let mut head = Head::own(status);
    head.own = headers;
    let lists = [
      self.server.rules.as_slice(),
      self.route.map_or(&[][..], |route| &route.rules),
    ];
    finish(self.rooms, visit, lists, "", None, &mut head);
    let length = file.length();
    // A longer one is here only if a rule has made a text of it, and then it stays as it is.
    let packing = match length <= LONGEST_PACKED {
      true => self.fit(visit, &mut head, Some(length)),
      false => None,
    };
    let copy = match self.copy_of(page, packing).await {
      Ok(copy) => copy,
      Err(_) => return Done::Broken,
    };
    let (file, pieces) = match &copy {
      Some(copy) => (copy, vec![Piece::Part(0..copy.length())]),
      None => (file, pieces),
    };
    let framing = if status == http::StatusCode::NOT_MODIFIED {
      Framing::Nothing
    } else if let Some(copy) = &copy {
      Framing::Length(usize::try_from(copy.length()).unwrap_or(usize::MAX))
    } else if head.has(&header::CONTENT_LENGTH) {
      Framing::Said
    } else {
      Framing::Length(0)
    };
    let (mut out, has_date) = (Buffer::default(), head.has(&header::DATE));
    let begun = client.way.begin(&head, framing, has_date, &mut out);
    if begun.is_err() {
      return Done::Broken;
    }
    let is_empty = |piece: &Piece| matches!(piece, Piece::Part(part) if part.is_empty());
    let mut pieces = pieces;
    pieces.retain(|piece| !is_empty(piece));
    if visit.known.request.method == Method::HEAD {
      pieces.clear();
    }
    visit.known.bytes = Some(0);
    let limit = self.rooms.config().limits.idle_timeout;
    let mut left = pieces.len();
    if left == 0 && client.send(limit, &mut out, &[], true).await.is_err() {
      return Done::Broken;
    }
    for piece in pieces {
      left -= 1;
      let (length, sent) = match piece {
        Piece::Text(text) => {
          let sent = client.send(limit, &mut out, text.as_bytes(), left == 0);
          (text.len() as u64, sent.await)
        }
        Piece::Part(part) => {
          let length = part.end - part.start;
          let clock = &mut *client.clock;
          let sent = client
            .way
            .send_file(clock, limit, &mut out, file, part, left == 0);
          (length, sent.await)
        }
      };
      if sent.is_err() {
        return Done::Broken;
      }
      visit.known.bytes = visit.known.bytes.map(|bytes| bytes + length);
    }
    visit.known.finished = true;
    Done::Good
  }
}

/// Does something that writes to a socket as soon as that has room.
fn poll_try<T>(
  socket: &TcpStream,
  cx: &mut Context<'_>,
  mut work: impl FnMut() -> io::Result<T>,
) -> Poll<io::Result<T>> {
  loop {
    ready!(socket.poll_write_ready(cx))?;
    match socket.try_io(Interest::WRITABLE, &mut work) {
      Err(error)
        if matches!(
          error.kind(),
          io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) => {}
      done => return Poll::Ready(done),
    }
  }
}

/// Lets the system send a part of a file, which saves two copies. What it can't send stays in
/// `part`.
pub async fn hand_over(
  socket: &TcpStream,
  clock: &mut Clock,
  limit: Duration,
  out: &mut Buffer,
  file: &Arc<OpenFile>,
  part: &mut Range<u64>,
) -> io::Result<()> {
  let late = || io::Error::from(io::ErrorKind::TimedOut);
  while !out.is_empty() {
    let sent = clock.within(limit, |cx| {
      poll_try(socket, cx, || send_first(socket, out.bytes()).transpose())
    });
    let Some(count) = sent.await.ok_or_else(late)?? else {
      return Ok(());
    };
    out.used(count);
  }
  while !part.is_empty() {
    let next = part.start..part.end.min(part.start + HANDED);
    if !file.is_near(&next) {
      let (file, next) = (Arc::clone(file), next.clone());
      spawn_blocking(move || file.fetch(next)).await??;
    }
    while part.start < next.end {
      let rest = part.start..next.end;
      let sent = clock.within(limit, |cx| {
        poll_try(socket, cx, || file.send_to(socket, &rest).transpose())
      });
      let Some(count) = sent.await.ok_or_else(late)?? else {
        return Ok(());
      };
      part.start += count;
    }
  }
  Ok(())
}

/// Reads a part of a file and sends it.
pub async fn copy<W: Way>(
  way: &mut W,
  clock: &mut Clock,
  limit: Duration,
  out: &mut Buffer,
  file: &Arc<OpenFile>,
  mut part: Range<u64>,
  is_last: bool,
) -> io::Result<()> {
  if let Some(bytes) = file.to_memory(&part) {
    return way.send_bytes(clock, limit, out, bytes, is_last).await;
  }
  let mut buffer = Buffer::large();
  while !part.is_empty() {
    let room = buffer.room();
    let most =
      usize::try_from(part.end - part.start).map_or(room.len(), |left| left.min(room.len()));
    let room = room.get_mut(..most).unwrap_or_default();
    if let Now::Read(count) = file.read_now(part.start, room)? {
      buffer.came(count);
      part.start += count as u64;
      let is_last = is_last && part.is_empty();
      let sent = way.send_from(clock, limit, out, &mut buffer, count, is_last);
      sent.await?;
      continue;
    }
    let next = part.start..part.end.min(part.start + CHUNK);
    part.start = next.end;
    let file = Arc::clone(file);
    let bytes = spawn_blocking(move || file.read(&next)).await??;
    let is_last = is_last && part.is_empty();
    way.send_bytes(clock, limit, out, bytes, is_last).await?;
  }
  Ok(())
}
