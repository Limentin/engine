//! Calls of clients in networks without UDP: their packets come inside a TCP or TLS connection, on
//! an address that HTTP has too.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::BytesMut;
use limentin_stream::{Datagram, Rewind, WAITING};
use limentin_webrtc::{Step, Tunnel};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::{self, Sender};
use tokio::time::{Instant, sleep_until, timeout};

use crate::webrtc::{Back, Door, Flow};

/// What one read can bring.
const PIECE: usize = 16 * 1024;

/// Reads the first bytes, which tell a relay from HTTP. No message of either is shorter.
pub async fn knock<S>(mut stream: S, limit: Duration) -> Result<(bool, [u8; 3], Rewind<S>), String>
where
  S: AsyncRead + Unpin,
{
  let mut first = [0; 3];
  let read = timeout(limit, stream.read_exact(&mut first)).await;
  let read = read.map_err(|_| "it says nothing".to_owned())?;
  read.map_err(|error| error.to_string())?;
  Ok((first[0] <= 3, first, Rewind::new(first.to_vec(), stream)))
}

/// One flow of the connection. A client has one for each address of the gateway that it tries.
struct Lane {
  call: u128,
  sender: Sender<Datagram>,
}

/// Counts the open connections.
struct Counted<'a>(&'a Door);

impl Drop for Counted<'_> {
  fn drop(&mut self) {
    self.0.relays.fetch_sub(1, Ordering::Relaxed);
  }
}

/// Carries the packets of a client until it leaves, `leave` is over, or it has shown no password
/// within `limit`.
pub async fn carry(
  mut stream: impl AsyncRead + AsyncWrite + Unpin,
  client: SocketAddr,
  door: Arc<Door>,
  limit: Duration,
  leave: impl Future<Output = ()>,
) -> std::io::Result<()> {
  let Some(offer) = door.relay() else {
    return Ok(());
  };
  door.relays.fetch_add(1, Ordering::Relaxed);
  let _counted = Counted(&door);
  let mut tunnel = Tunnel::new(offer.terms.clone(), client);
  let first = Instant::now() + limit;
  let mut bytes = BytesMut::new();
  let (sender, mut packets) = mpsc::channel(WAITING);
  let mut lanes: HashMap<SocketAddr, Lane> = HashMap::new();
  let mut leave = std::pin::pin!(leave);
  loop {
    let end = tunnel.until().map_or(first, Instant::from_std);
    // A message never is longer than twice 64 KiB, and each is taken once it is complete.
    bytes.reserve(PIECE);
    tokio::select! {
      count = stream.read_buf(&mut bytes) => if count? == 0 {
        return Ok(());
      },
      Some((from, datagrams)) = packets.recv() => {
        let mut out = Vec::new();
        for packet in Datagram::iter(&datagrams) {
          out.extend(tunnel.wrap(from, packet));
        }
        stream.write_all(&out).await?;
        stream.flush().await?;
        continue;
      }
      () = sleep_until(end) => return Ok(()),
      () = &mut leave => return Ok(()),
    }
    while let Some(step) = tunnel
      .take(&mut bytes)
      .map_err(|_| std::io::ErrorKind::InvalidData)?
    {
      match step {
        Step::Nothing => {}
        Step::Answer(answer) => stream.write_all(&answer).await?,
        Step::Goodbye(answer) => {
          stream.write_all(&answer).await?;
          return stream.shutdown().await;
        }
        Step::Packet(to, packet) => {
          let packet = Datagram::single(packet);
          let back = || Back::Relay(sender.clone(), to);
          pass(&door, &mut lanes, to, client, packet, back);
        }
      }
    }
    stream.flush().await?;
  }
}

fn pass(
  door: &Arc<Door>,
  lanes: &mut HashMap<SocketAddr, Lane>,
  to: SocketAddr,
  client: SocketAddr,
  packet: Datagram,
  back: impl Fn() -> Back,
) {
  let lane = lanes.get(&to);
  let lane = lane.filter(|lane| !lane.sender.is_closed());
  if let Some(lane) = lane.filter(|lane| !door.is_for_another(&packet, lane.call)) {
    // Without room, it is lost like in a full network.
    let _ = lane.sender.try_send(packet);
    return;
  }
  lanes.remove(&to);
  let Some(path) = door.let_in(&packet, client) else {
    return;
  };
  let (sender, receiver) = mpsc::channel(WAITING);
  let _ = sender.try_send(packet);
  let call = path.call.id;
  lanes.insert(to, Lane { call, sender });
  let flow = Flow {
    path,
    client,
    back: back(),
    receiver,
    quiet: Arc::default(),
  };
  tokio::spawn(flow.run());
}
