use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::{hkdf, hmac};
use limentin_config::ServerId;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{
  EndpointConfig, IdleTimeout, Incoming, Runtime, ServerConfig, TokioRuntime, TransportConfig,
};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::connection::Connection;
use crate::elsewhere::{Ports, Visitors};
use crate::id::Ids;
use crate::session::{allow_datagrams, allow_sessions};
use crate::shared::{SharedSocket, Strangers};
use crate::trace::Traces;
use crate::transport::var_int;

/// Of one address.
const MOST_SOCKETS: usize = 128;
/// For each connection.
const MOST_REQUESTS: u32 = 128;
/// HTTP/3 needs three streams for itself, and browsers open a few more only to test us.
const MOST_SIDE_STREAMS: u32 = 8;
/// What a client may send before the backend has taken it, in bytes.
const STREAM_WINDOW: u32 = 256 * 1024;
const CONNECTION_WINDOW: u32 = 1024 * 1024;
/// What we keep of all answers until the client has confirmed it, in bytes. It limits how fast one
/// connection can be: this much for each round trip.
const SEND_WINDOW: u64 = 8 * 1024 * 1024;
/// For the handshake. Post-quantum certificates need more than usual.
const CRYPTO_BUFFER: usize = 64 * 1024;
/// Finds clients that are gone without a goodbye.
const PING_EVERY: Duration = Duration::from_secs(20);
const GONE_AFTER: u32 = 40_000;
/// Clients that knocked and that we haven't looked at yet, and what is kept of each, in bytes.
const MOST_WAITING: usize = 1024;
const KEPT_OF_WAITING: u64 = 64 * 1024;

/// An open UDP address that speaks QUIC.
pub struct Endpoint {
  quic: quinn::Endpoint,
  template: ServerConfig,
  transport: Arc<TransportConfig>,
  with_sessions: Arc<TransportConfig>,
  with_tunnels: Arc<TransportConfig>,
  traces: Traces,
}

/// How many sockets an address can have. With more than one, the id of a connection has to say which
/// one it belongs to, and with a long `server_id` there is no room for that.
#[must_use]
pub fn most_sockets(id: &ServerId) -> usize {
  let has_room = Ids::new(id, 0).is_some_and(|ids| ids.have_sockets());
  if has_room { MOST_SOCKETS } else { 1 }
}

/// What a client may use datagrams for, beside its requests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatagramsFor {
  Nothing,
  /// `WebTransport` sessions, which also have streams.
  Sessions,
  /// Tunnels for UDP (RFC 9298).
  Tunnels,
}

/// How a new connection is let in.
pub struct Terms {
  pub tls: Arc<rustls::ServerConfig>,
  /// Takes requests that come with the first packet of a client who was here before.
  pub early_data: bool,
  pub datagrams: DatagramsFor,
  /// How long the handshake may take.
  pub handshake: Duration,
  pub trace_folder: Option<PathBuf>,
}

impl Endpoint {
  /// With the same `secret`, a restarted gateway can tell clients of the old one that their
  /// connection is gone. Otherwise they find out by waiting. `strangers` gets what isn't QUIC, and
  /// `ports` knows about other gateways. Several sockets can have the same address, and `number` is
  /// the one of this one, from 0.
  ///
  /// # Errors
  /// When the socket or the TLS settings can't be used.
  pub fn open(
    (socket, number): (UdpSocket, u8),
    tls: Arc<rustls::ServerConfig>,
    server_id: Option<&ServerId>,
    secret: Option<&[u8]>,
    traces: Traces,
    strangers: Strangers,
    ports: &Arc<Ports>,
  ) -> io::Result<Self> {
    let mut retries = None;
    let mut config = secret.map_or_else(EndpointConfig::default, |secret_bytes| {
      let secret = hmac::Key::new(hmac::HMAC_SHA256, secret_bytes);
      let own = hmac::sign(&secret, b"limentin: resets of QUIC connections");
      let key = hmac::Key::new(hmac::HMAC_SHA256, own.as_ref());
      // Whoever has the same secret believes what this gateway wrote for a client to bring back.
      let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"limentin: QUIC");
      retries = Some(salt.extract(secret_bytes));
      EndpointConfig::new(Arc::new(key))
    });
    let mut own_ids = None;
    if let Some(id) = server_id {
      let wrong = || io::Error::other("the server_id of QUIC can't be used");
      let ids = Ids::new(id, ports.process()).ok_or_else(wrong)?;
      let ids = ids.of_socket(number);
      own_ids = Some(ids.clone());
      config.cid_generator(move || Box::new(ids.clone()));
    }
    // Otherwise some packets would look like those of a call.
    config.grease_quic_bit(false);
    let transport = Arc::new(transport_config(DatagramsFor::Nothing));
    let mut template = ServerConfig::with_crypto(crypto(tls)?);
    template
      .transport_config(Arc::clone(&transport))
      .max_incoming(MOST_WAITING)
      .incoming_buffer_size(KEPT_OF_WAITING);
    if let Some(retries) = retries {
      template.token_key(Arc::new(retries));
    }
    let port = socket.local_addr()?.port();
    let socket = Arc::new(SharedSocket {
      socket: TokioRuntime.wrap_udp_socket(socket)?,
      strangers,
      visitors: Visitors::new(port, own_ids, Arc::clone(ports)),
    });
    ports.add(port, number, &socket);
    let quic = quinn::Endpoint::new_with_abstract_socket(
      config,
      Some(template.clone()),
      socket,
      Arc::new(TokioRuntime),
    )?;
    Ok(Self {
      quic,
      template,
      transport,
      with_sessions: Arc::new(transport_config(DatagramsFor::Sessions)),
      with_tunnels: Arc::new(transport_config(DatagramsFor::Tunnels)),
      traces,
    })
  }

  /// # Errors
  /// When the system doesn't say it.
  pub fn local_addr(&self) -> io::Result<SocketAddr> {
    self.quic.local_addr()
  }

  /// The next client that wants a connection.
  pub async fn next(self: &Arc<Self>) -> Option<Knock> {
    let incoming = self.quic.accept().await?;
    Some(Knock {
      endpoint: Arc::clone(self),
      incoming,
    })
  }

  /// Turns every new client away. Open connections go on.
  pub fn close_door(&self) {
    self.quic.set_server_config(None);
  }
}

fn crypto(tls: Arc<rustls::ServerConfig>) -> io::Result<Arc<QuicServerConfig>> {
  let crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
  Ok(Arc::new(crypto))
}

fn transport_config(datagrams: DatagramsFor) -> TransportConfig {
  let mut transport = TransportConfig::default();
  transport
    .max_concurrent_bidi_streams(MOST_REQUESTS.into())
    .max_concurrent_uni_streams(MOST_SIDE_STREAMS.into())
    .stream_receive_window(STREAM_WINDOW.into())
    .receive_window(CONNECTION_WINDOW.into())
    .send_window(SEND_WINDOW)
    .crypto_buffer_size(CRYPTO_BUFFER)
    .keep_alive_interval(Some(PING_EVERY))
    .max_idle_timeout(Some(IdleTimeout::from(quinn::VarInt::from_u32(GONE_AFTER))))
    .datagram_receive_buffer_size(None);
  match datagrams {
    DatagramsFor::Nothing => {}
    DatagramsFor::Sessions => allow_sessions(&mut transport),
    DatagramsFor::Tunnels => allow_datagrams(&mut transport),
  }
  transport
}

/// What all packets of one attempt have in common.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Attempt(SocketAddr, quinn::ConnectionId);

/// A client that wants a connection. Nothing was calculated for it yet.
pub struct Knock {
  endpoint: Arc<Endpoint>,
  incoming: Incoming,
}

impl Knock {
  #[must_use]
  pub fn client(&self) -> SocketAddr {
    self.incoming.remote_address()
  }

  #[must_use]
  pub fn attempt(&self) -> Attempt {
    Attempt(self.client(), self.incoming.orig_dst_cid())
  }

  /// Which of our addresses it wants to reach, where the system says it.
  #[must_use]
  pub fn local_ip(&self) -> Option<IpAddr> {
    self.incoming.local_ip()
  }

  /// Whether it has shown that it gets what we send to its address.
  #[must_use]
  pub fn has_checked_address(&self) -> bool {
    self.incoming.remote_address_validated()
  }

  /// Asks for that. A client that does it knocks again.
  pub fn check_address(self) {
    // Only somebody who has already done it can't be asked, and then it is refused.
    let _ = self.incoming.retry();
  }

  /// Browsers go on with TCP then.
  pub fn refuse(self) {
    self.incoming.refuse();
  }

  /// The handshake. Whatever is in `until_done` is dropped at its end.
  ///
  /// # Errors
  /// Says why there is no connection.
  pub async fn accept<T: Send + 'static>(
    self,
    terms: &Terms,
    until_done: T,
  ) -> Result<Connection, String> {
    let endpoint = self.endpoint;
    let mut config = endpoint.template.clone();
    config.crypto = crypto(Arc::clone(&terms.tls)).map_err(|error| error.to_string())?;
    if let Some(folder) = &terms.trace_folder {
      let id = self.incoming.orig_dst_cid().to_string();
      let mut transport = transport_config(terms.datagrams);
      transport.qlog_stream(endpoint.traces.open(folder, &id));
      config.transport_config(Arc::new(transport));
    } else {
      config.transport_config(Arc::clone(match terms.datagrams {
        DatagramsFor::Nothing => &endpoint.transport,
        DatagramsFor::Sessions => &endpoint.with_sessions,
        DatagramsFor::Tunnels => &endpoint.with_tunnels,
      }));
    }
    let connecting = self
      .incoming
      .accept_with(Arc::new(config))
      .map_err(|error| error.to_string())?;
    let limit = terms.handshake;
    let (done, confirmed) = watch::channel(false);
    if !terms.early_data {
      let connection = timeout(limit, connecting)
        .await
        .map_err(|_| "no handshake in time".to_owned())?
        .map_err(|error| error.to_string())?;
      let _ = done.send(true);
      return Ok(Connection::new(connection, confirmed, terms.datagrams));
    }
    let (connection, handshake) = match connecting.into_0rtt() {
      Ok(both) => both,
      Err(_) => return Err("no early data".to_owned()),
    };
    let watched = connection.clone();
    tokio::spawn(async move {
      if timeout(limit, handshake).await.is_err() {
        watched.close(var_int(0), b"no handshake in time");
      } else if watched.close_reason().is_none() {
        let _ = done.send(true);
      }
      drop(until_done);
    });
    Ok(Connection::new(connection, confirmed, terms.datagrams))
  }
}
