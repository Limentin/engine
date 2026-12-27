use std::net::SocketAddr;
use std::time::Duration;

use limentin_base::Name;

use crate::{HostPattern, Rule};

/// Addresses, and what to do with the TCP connections or UDP sessions for them.
#[derive(Clone, Debug)]
pub struct Stream {
  pub name: Name,
  pub protocol: Protocol,
  /// At least one.
  pub listen: Vec<SocketAddr>,
  pub enabled: bool,
  /// Which clients it is for, by the host that they ask for in the TLS handshake. Empty: all that
  /// no other stream on this address names.
  pub hosts: Vec<HostPattern>,
  /// The gateway only reads whom the client wants to reach. The server ends TLS.
  pub pass_tls: bool,
  /// What a client says before TLS starts.
  pub start_tls: Option<StartTls>,
  /// What it speaks, for clients that ask when TLS starts. Empty: it doesn't say.
  pub alpn: Vec<String>,
  /// Without it, its rules always give the answer.
  pub pool: Option<Name>,
  /// They run once for each connection or session.
  pub rules: Vec<Rule>,
  /// Connects to the port that the client chose, instead of the one of the server.
  pub keep_port: bool,
  /// Without any byte in either direction.
  pub idle: Duration,
  /// At the same time. More are closed at once.
  pub connections: Option<usize>,
  pub connections_per_second: Option<u32>,
  pub datagrams: Datagrams,
  /// Its clients ask DNS questions, and the entry of `Config::dns` with its name says more.
  pub dns: bool,
}

/// Whether another address of the list already takes everything for this one: `0.0.0.0:80` also
/// gets what is sent to `10.0.0.1:80`.
#[must_use]
pub fn is_behind(address: SocketAddr, mut others: impl Iterator<Item = SocketAddr>) -> bool {
  !address.ip().is_unspecified()
    && address.port() != 0
    && others.any(|other| {
      other.ip().is_unspecified()
        && other.port() == address.port()
        && other.is_ipv4() == address.is_ipv4()
    })
}

/// What a UDP server is expected to do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Datagrams {
  /// How many answers each datagram of a client gets. After them, the session is over. Without it,
  /// only silence ends a session.
  pub answers: Option<u32>,
  /// If there are answers to expect: how long to wait for the first one before another server gets
  /// the same datagrams.
  pub answer_timeout: Duration,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Protocol {
  Tcp,
  Udp,
}

impl Protocol {
  #[must_use]
  pub fn name(self) -> &'static str {
    match self {
      Self::Tcp => "tcp",
      Self::Udp => "udp",
    }
  }
}

/// How a protocol switches to TLS on a connection that starts without it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartTls {
  Postgres,
}

impl StartTls {
  /// What a client says to ask for TLS. The server answers with an `S` if it can.
  /// <https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-SSL>
  #[must_use]
  pub fn question(self) -> [u8; 8] {
    match self {
      Self::Postgres => [0, 0, 0, 8, 4, 210, 22, 47],
    }
  }
}
