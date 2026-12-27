//! The way of an answer from a server to the client.

use std::time::Duration;

use limentin_upstream::Wires;
use limentin_workers::Buffer;

use crate::Client;
use crate::ask::{Event, Got};
use crate::chunks::Chunks;
use crate::facts::Known;
use crate::head::Ends;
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
    } = got;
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
      let clock = &mut *self.clock;
      let sent = self
        .way
        .send_from(clock, limit, &mut out, &mut buffer, length, is_last);
      if sent.await.is_err() {
        return false;
      }
      known.bytes = known.bytes.map(|bytes| bytes + length as u64);
      if is_last {
        known.finished = true;
        return true;
      }
      out.let_go();
      let Some((stream, _)) = &mut server else {
        return false;
      };
      match self.read_from(stream, limits.server, &mut buffer).await {
        Event::Came(Ok(0)) if matches!(rest, Rest::ToTheEnd) => is_over = true,
        Event::Came(Ok(1..)) => {}
        _ => return false,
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
