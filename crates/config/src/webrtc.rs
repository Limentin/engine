use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use limentin_base::Name;

/// A UDP address for the packets of `WebRTC` calls. Only calls that a route announced get in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebRtc {
  pub name: Name,
  /// HTTP/3 may have the same one.
  pub listen: SocketAddr,
  /// Where clients find it, the best one first. Without a port, it is the one of `listen`.
  pub public: Vec<(IpAddr, Option<u16>)>,
  pub calls: usize,
  pub calls_per_client: usize,
  /// Addresses that a client may use for one call.
  pub paths_per_call: usize,
  /// How long a call may be without a packet of its client.
  pub silence: Duration,
  pub relay: Option<Relay>,
}

/// Takes the packets of calls over TCP or TLS too (TURN, RFC 8656), for networks without UDP.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Relay {
  /// Addresses of virtual servers.
  pub listen: Vec<SocketAddr>,
  /// What clients are told, such as `turns:calls.example.com:443?transport=tcp`.
  pub urls: Vec<String>,
  /// Signs the passwords. Without it, only those that the gateway gives out itself work.
  pub secret_file: Option<PathBuf>,
  /// Of a password.
  pub lifetime: Duration,
}
