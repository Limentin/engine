//! The way of an answer from a server to the client.

use std::future::poll_fn;
use std::io;
use std::task::Poll;
use std::time::Duration;

use limentin_http::{After, Packer};
use limentin_upstream::{Stream, Wires};
use limentin_workers::Buffer;

use crate::Client;
use crate::ask::{Event, Got};
use crate::chunks::Chunks;
use crate::facts::Known;
use crate::head::Ends;
use crate::io::poll_read;
use crate::way::Way;

pub struct Limits {
  /// How long the server may stay silent.
  pub server: Duration,
  /// How long the client may take nothing.
  pub client: Duration,
}

/// What of a body is still to come.
enum Rest {
  Nothing,
  Bytes(u64),
  Chunks(Chunks),
  ToTheEnd,
}

/// The data at the front of the buffer, and whether it is the last.
struct Piece {
  length: usize,
  is_last: bool,
}

impl Rest {
  /// Looks at what came. `Err`: nobody can say what it means.
  fn take(&mut self, buffer: &mut Buffer) -> Result<Piece, ()> {
    let there = buffer.bytes().len();
    Ok(match self {
      Self::Nothing => Piece {
        length: 0,
        is_last: true,
      },
      Self::Bytes(left) => {
        let length = usize::try_from(*left).map_or(there, |left| left.min(there));
        *left -= length as u64;
        Piece {
          length,
          is_last: *left == 0,
        }
      }
      Self::Chunks(chunks) => Piece {
        length: chunks.unpack(buffer.bytes_mut()).map_err(drop)?,
        is_last: chunks.is_over(),
      },
      Self::ToTheEnd => Piece {
        length: there,
        is_last: false,
      },
    })
  }
}

/// A body that is packed on its way.
struct Packing {
  packer: Packer,
  /// What the client hasn't got yet.
  packed: Buffer,
}

impl Packing {
  fn new(packer: Packer) -> Self {
    let packed = Buffer::large();
    Self { packer, packed }
  }
}

/// Reads what is there already. `None`: nothing.
async fn read_now(stream: &mut Stream, buffer: &mut Buffer) -> Option<io::Result<usize>> {
  poll_fn(|cx| {
    Poll::Ready(match poll_read(stream, cx, buffer) {
      Poll::Ready(read) => Some(read),
      Poll::Pending => None,
    })
  })
  .await
}

impl<W: Way> Client<'_, W> {
  /// Sends the head in `out` and the body after it. `false`: something broke off, and nobody can
  /// use the connection any more.
  pub async fn pass_on(
    &mut self,
    got: Got,
    mut out: Buffer,
    known: &mut Known<'_>,
    wires: &Wires,
    limits: &Limits,
  ) -> bool {
    let Got {
      stream,
      place,
      mut buffer,
      ends,
      is_reusable,
      taken,
      packer,
    } = got;
    let mut packing = packer.map(Packing::new);
    let is_chunked = matches!(ends, Ends::Chunked | Ends::WithTheConnection);
    let mut rest = match ends {
      Ends::AtOnce => Rest::Nothing,
      Ends::After(length) => Rest::Bytes(length),
      Ends::Chunked => Rest::Chunks(Chunks::new()),
      Ends::WithTheConnection => Rest::ToTheEnd,
    };
    known.bytes = Some(0);
    let mut server = Some((stream, taken));
    let mut is_over = false;
    loop {
      let Ok(piece) = rest.take(&mut buffer) else {
        // What was good before still reaches the client.
        let _ = self.send(limits.client, &mut out, &[], false).await;
        return false;
      };
      let is_last = piece.is_last || is_over;
      if is_last && let Some((stream, taken)) = server.take() {
        // Others can have the server while the client takes the rest.
        let has_more = buffer.bytes().len() > piece.length && !is_chunked;
        if is_reusable && !has_more && !is_over {
          wires.give_back(place, stream);
        }
        drop(taken);
      }
      let (length, limit) = (piece.length, limits.client);
      let sent = if let Some(packing) = &mut packing {
        let text = buffer.bytes().get(..length).unwrap_or_default();
        let after = if is_last { After::End } else { After::More };
        let sent = self.pack(packing, limit, &mut out, text, after).await;
        buffer.used(usize::MAX);
        sent
      } else {
        let clock = &mut *self.clock;
        let sent = self
          .way
          .send_from(clock, limit, &mut out, &mut buffer, length, is_last);
        sent.await.map(|()| length)
      };
      let Ok(sent) = sent else {
        return false;
      };
      known.bytes = known.bytes.map(|bytes| bytes + sent as u64);
      if is_last {
        known.finished = true;
        return true;
      }
      out.let_go();
      let Some((stream, _)) = &mut server else {
        return false;
      };
      if let Some(packing) = &mut packing {
        // Only when the server pauses, the client gets what isn't much yet.
        match read_now(stream, &mut buffer).await {
          Some(Ok(1..)) => continue,
          Some(Ok(0)) if matches!(rest, Rest::ToTheEnd) => {
            is_over = true;
            continue;
          }
          Some(_) => return false,
          None => {}
        }
        let sent = self.pack(packing, limits.client, &mut out, &[], After::Pause);
        let Ok(sent) = sent.await else {
          return false;
        };
        known.bytes = known.bytes.map(|bytes| bytes + sent as u64);
      }
      match self.read_from(stream, limits.server, &mut buffer).await {
        Event::Came(Ok(0)) if matches!(rest, Rest::ToTheEnd) => is_over = true,
        Event::Came(Ok(1..)) => {}
        _ => return false,
      }
    }
  }

  /// Packs a piece and sends what has become of it. It says how much that was.
  async fn pack(
    &mut self,
    packing: &mut Packing,
    limit: Duration,
    out: &mut Buffer,
    mut text: &[u8],
    after: After,
  ) -> io::Result<usize> {
    let Packing { packer, packed } = packing;
    let mut all = 0;
    loop {
      let step = packer.step(&mut text, packed.room(), after)?;
      packed.came(step.written);
      let is_last = step.is_done && after == After::End;
      let has_something = !packed.is_empty() || !out.is_empty();
      let is_due = step.is_done && after == After::Pause && has_something;
      if is_last || is_due || packed.is_full() {
        let length = packed.bytes().len();
        all += length;
        let clock = &mut *self.clock;
        let sent = self
          .way
          .send_from(clock, limit, out, packed, length, is_last);
        sent.await?;
      }
      if step.is_done {
        return Ok(all);
      }
    }
  }

  pub async fn send(
    &mut self,
    limit: Duration,
    out: &mut Buffer,
    data: &[u8],
    is_last: bool,
  ) -> std::io::Result<()> {
    let send = self.way.send(self.clock, limit, out, data, is_last);
    send.await
  }
}
