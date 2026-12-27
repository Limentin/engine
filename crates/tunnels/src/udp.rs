//! UDP through HTTP (RFC 9298). What a client sends goes to one address and nowhere else, and only
//! answers from there come back.

use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use limentin_forward::{Allowed, Capsules, Destination, Refusal, put_payload, read_payload, wrap};
use limentin_quic::TunnelDatagrams;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until, timeout};

use crate::answer::Both;
use crate::visit::Visit;
use crate::{Caller, Leave, Proxy};

/// The largest datagram there is.
const LARGEST: usize = 65_535;
/// What one read of capsules can bring, and the same for a client that has datagrams and hardly ever
/// uses its stream.
const PIECE: usize = 16 * 1024;
const SMALL_PIECE: usize = 256;

thread_local! {
  /// Tunnels are many, and only one at a time reads on each thread.
  static PACKET: RefCell<Vec<u8>> = RefCell::new(vec![0; LARGEST]);
}

impl Proxy {
  pub(crate) async fn open_udp(
    &self,
    to: &Destination,
    allowed: &Allowed<'_>,
    caller: &Caller,
  ) -> Result<(UdpSocket, SocketAddr), Refusal> {
    if self.next_for(allowed).is_some() {
      return Err(Refusal::NotAllowed);
    }
    let addresses = self.addresses(to, allowed, caller).await?;
    // Nobody answers when a socket opens, so only a missing kind of address shows here.
    let mut opened = addresses.into_iter().filter_map(|address| {
      let socket = self.direct.open_udp(address.into(), None).ok()?;
      Some((socket, address))
    });
    opened.next().ok_or(Refusal::Unreachable)
  }
}

/// What a client sends, over both of its ways.
struct FromClient {
  datagrams: Option<TunnelDatagrams>,
  capsules: Capsules,
}

impl FromClient {
  async fn datagram(&mut self) -> Option<Bytes> {
    match &mut self.datagrams {
      Some(datagrams) => datagrams.receive().await,
      None => std::future::pending().await,
    }
  }
}

/// A packet that nobody takes is lost, as on any other way. `Err` when the socket is of no use any
/// more, such as after "nobody listens there".
fn send(socket: &UdpSocket, payload: &[u8], visit: &Visit) -> io::Result<()> {
  match socket.try_send(payload) {
    Ok(sent) => {
      let sent = u64::try_from(sent).unwrap_or(0);
      visit.received.fetch_add(sent, Ordering::Relaxed);
      Ok(())
    }
    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => Err(error),
    Err(_) => Ok(()),
  }
}

/// Waits for a packet of the server and puts it into `out` as the client wants it. Returns its
/// length.
async fn receive(socket: &UdpSocket, out: &mut BytesMut, as_capsule: bool) -> io::Result<usize> {
  loop {
    socket.readable().await?;
    let received = PACKET.with_borrow_mut(|packet| {
      let count = socket.try_recv(packet)?;
      let payload = packet.get(..count).unwrap_or_default();
      out.clear();
      if as_capsule {
        wrap(out, payload);
      } else {
        put_payload(out, payload);
      }
      Ok(count)
    });
    match received {
      Err(error) if io::Error::kind(&error) == io::ErrorKind::WouldBlock => {}
      received => return received,
    }
  }
}

pub async fn carry(
  stream: Box<dyn Both>,
  datagrams: Option<TunnelDatagrams>,
  socket: UdpSocket,
  mut visit: Visit,
  idle: Duration,
  leave: Leave,
) {
  let passes = std::mem::take(&mut visit.passes);
  let datagrams = datagrams.filter(TunnelDatagrams::are_possible);
  let (mut reader, mut writer) = tokio::io::split(stream);
  let as_capsules = datagrams.is_none();
  let mut piece = vec![0; if as_capsules { PIECE } else { SMALL_PIECE }];
  let mut client = FromClient {
    datagrams,
    capsules: Capsules::default(),
  };
  let mut out = BytesMut::new();
  let mut leave = pin!(leave);
  let mut last = Instant::now();
  let mut rest_until = last;
  loop {
    tokio::select! {
      () = &mut leave => break,
      () = sleep_until(last + idle) => break,
      read = reader.read(&mut piece) => {
        let Ok(count @ 1..) = read else {
          visit.finished = true;
          break;
        };
        client.capsules.push(piece.get(..count).unwrap_or_default());
        let sent = loop {
          match client.capsules.take() {
            Ok(Some(payload)) => if send(&socket, &payload, &visit).is_err() {
              break false;
            },
            Ok(None) => break true,
            Err(_) => break false,
          }
        };
        if !sent {
          break;
        }
        last = Instant::now();
      }
      datagram = client.datagram() => {
        let Some(datagram) = datagram else {
          // The connection is over, and the stream says so too.
          client.datagrams = None;
          continue;
        };
        // Kinds that nobody agreed on are dropped.
        if let Some(payload) = read_payload(&datagram)
          && send(&socket, &payload, &visit).is_err()
        {
          break;
        }
        last = Instant::now();
      }
      count = async {
        sleep_until(rest_until).await;
        receive(&socket, &mut out, as_capsules).await
      } => {
        let Ok(count) = count else {
          break;
        };
        if as_capsules {
          let write = async {
            writer.write_all(&out).await?;
            writer.flush().await
          };
          if !matches!(timeout(idle, write).await, Ok(Ok(()))) {
            break;
          }
        } else if !client.datagrams.as_ref().is_some_and(|client| client.send(&out)) {
          // Too large for the way to the client, which finds out by itself what fits.
          continue;
        }
        visit.sent += u64::try_from(count).unwrap_or(0);
        last = Instant::now();
        rest_until = last + passes.pace(count);
      }
    }
  }
  let _ = timeout(idle, writer.shutdown()).await;
}
