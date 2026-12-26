//! One UDP port for QUIC and others. The first byte of a datagram tells them apart (RFC 9443).

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use crate::elsewhere::{Visitors, send};

/// Datagrams that are not for QUIC, as they came with one call to the system.
#[derive(Clone, Copy, Debug)]
pub struct Stranger<'a> {
  pub from: SocketAddr,
  pub to: Option<IpAddr>,
  pub bytes: &'a [u8],
  /// Of each of them, except for the last.
  pub length: usize,
}

/// Gets them. It must be quick, because QUIC waits.
pub type Strangers = Arc<dyn Fn(Stranger<'_>) + Send + Sync>;

/// QUIC always sets the second bit, because we don't tell clients that they may leave it out.
fn is_quic(datagram: &[u8]) -> bool {
  let first = datagram.first();
  first.is_none_or(|first| matches!(first, 64..=127 | 192..=255))
}

pub struct SharedSocket {
  pub socket: Arc<dyn AsyncUdpSocket>,
  pub strangers: Strangers,
  pub visitors: Visitors,
}

impl fmt::Debug for SharedSocket {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.socket.fmt(formatter)
  }
}

impl AsyncUdpSocket for SharedSocket {
  fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
    Arc::clone(&self.socket).create_io_poller()
  }

  fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
    send(self, transmit)
  }

  fn poll_recv(
    &self,
    cx: &mut Context<'_>,
    buffers: &mut [IoSliceMut<'_>],
    about: &mut [RecvMeta],
  ) -> Poll<io::Result<usize>> {
    let count = self.visitors.receive(cx, buffers, about);
    if count > 0 {
      return Poll::Ready(Ok(count));
    }
    if self.visitors.is_given_away() {
      return Poll::Pending;
    }
    let count = ready!(self.socket.poll_recv(cx, buffers, about))?;
    for (buffer, about) in buffers.iter().zip(about.iter_mut()).take(count) {
      let bytes = buffer.get(..about.len).unwrap_or_default();
      if !is_quic(bytes) {
        (self.strangers)(Stranger {
          from: about.addr,
          to: about.dst_ip,
          bytes,
          length: about.stride,
        });
        // Nothing is left for QUIC.
        about.len = 0;
      } else if self
        .visitors
        .pass_on(about.addr, about.dst_ip, bytes, about.stride)
      {
        about.len = 0;
      }
    }
    Poll::Ready(Ok(count))
  }

  fn local_addr(&self) -> io::Result<SocketAddr> {
    self.socket.local_addr()
  }

  fn max_transmit_segments(&self) -> usize {
    self.socket.max_transmit_segments()
  }

  fn max_receive_segments(&self) -> usize {
    self.socket.max_receive_segments()
  }

  fn may_fragment(&self) -> bool {
    self.socket.may_fragment()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_first_byte_tells_quic_from_calls() {
    // The first packet of a QUIC connection, and a later one.
    for first in [0xc0, 0xff, 0x40, 0x7f] {
      assert!(is_quic(&[first]), "{first}");
    }
    // STUN, DTLS, RTP and RTCP.
    for first in [0, 1, 20, 22, 63, 0x80, 0xbf] {
      assert!(!is_quic(&[first]), "{first}");
    }
    assert!(is_quic(&[]), "nobody wants an empty one");
  }
}
