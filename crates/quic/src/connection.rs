use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use limentin_tls::is_post_quantum;
use quinn_proto::crypto::rustls::HandshakeData;
use rustls::pki_types::CertificateDer;
use tokio::sync::watch;

/// The connection of one client. It lives until this is dropped or [`Connection::serve`] ends.
#[derive(Clone)]
pub struct Connection {
  pub(crate) quic: quinn::Connection,
  /// Turns true at the end of the handshake.
  confirmed: watch::Receiver<bool>,
  /// Whether it may have `WebTransport` sessions.
  pub(crate) webtransport: bool,
}

/// What the handshake said about a client.
pub struct Facts {
  /// The host it wanted to reach.
  pub host: Option<String>,
  /// Whether a quantum computer can't find its keys.
  pub post_quantum: bool,
  /// Its own certificate.
  pub certificate: Option<CertificateDer<'static>>,
}

/// How well the network works for a connection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Numbers {
  pub sent_packets: u64,
  pub lost_packets: u64,
  pub round_trip: Duration,
}

impl Connection {
  pub(crate) fn new(
    quic: quinn::Connection,
    confirmed: watch::Receiver<bool>,
    webtransport: bool,
  ) -> Self {
    Self {
      quic,
      confirmed,
      webtransport,
    }
  }

  /// Where the client is now. It changes when a phone leaves its Wi-Fi.
  #[must_use]
  pub fn client(&self) -> SocketAddr {
    self.quic.remote_address()
  }

  /// Which of our addresses it reached, where the system says it.
  #[must_use]
  pub fn local_ip(&self) -> Option<IpAddr> {
    self.quic.local_ip()
  }

  /// Waits for the end of the handshake. Until then, somebody else may be repeating what the
  /// client once sent. Says whether it worked.
  pub async fn is_confirmed(&self) -> bool {
    self.confirmed.clone().wait_for(|done| *done).await.is_ok()
  }

  /// What the handshake said. Only to ask once it is over, or once there is a request: before
  /// that, both sides haven't agreed on it.
  #[must_use]
  pub fn facts(&self) -> Option<Facts> {
    let said = self.quic.handshake_data()?;
    let said = said.downcast::<HandshakeData>().ok()?;
    let chain = self.quic.peer_identity();
    let chain = chain.and_then(|chain| chain.downcast::<Vec<CertificateDer<'static>>>().ok());
    Some(Facts {
      host: said.server_name.clone(),
      post_quantum: is_post_quantum(said.negotiated_key_exchange_group),
      certificate: chain.and_then(|chain| chain.into_iter().next()),
    })
  }

  #[must_use]
  pub fn numbers(&self) -> Numbers {
    let path = self.quic.stats().path;
    Numbers {
      sent_packets: path.sent_packets,
      lost_packets: path.lost_packets,
      round_trip: path.rtt,
    }
  }
}
