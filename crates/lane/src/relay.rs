//! The way of an answer from a server to the client.

use std::time::Duration;

use limentin_upstream::Wires;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::Client;
use crate::ask::{Event, Got};
use crate::buffer::Buffer;
use crate::chunks::Chunks;
use crate::facts::Known;
use crate::head::Ends;
use crate::io::send;

/// Pieces up to this size are copied behind what comes before them, which is cheaper than to hand
/// them to the system one by one.
const SMALL: usize = 4 * 1024;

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

impl<S> Client<'_, S>
where
  S: AsyncRead + AsyncWrite + Unpin,
{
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
        let _ = self.send(&limits.client, [out.bytes(), &[], &[]]).await;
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
      let data = buffer.bytes().get(..piece.length).unwrap_or_default();
      let mut end: &[u8] = b"";
      if is_chunked {
        if !data.is_empty() {
          out.add(format!("{:x}\r\n", data.len()).as_bytes());
        }
        end = match (data.is_empty(), is_last) {
          (false, false) => b"\r\n",
          (false, true) => b"\r\n0\r\n\r\n",
          (true, true) => b"0\r\n\r\n",
          (true, false) => b"",
        };
      }
      let sent = if data.len() <= SMALL {
        out.add(data);
        out.add(end);
        self.send(&limits.client, [out.bytes(), &[], &[]]).await
      } else {
        self.send(&limits.client, [out.bytes(), data, end]).await
      };
      if sent.is_err() {
        return false;
      }
      known.bytes = known.bytes.map(|bytes| bytes + piece.length as u64);
      out.used(usize::MAX);
      buffer.used(usize::MAX);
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

  pub async fn send(&mut self, limit: &Duration, pieces: [&[u8]; 3]) -> std::io::Result<()> {
    send(self.stream, self.clock, *limit, pieces).await
  }
}
