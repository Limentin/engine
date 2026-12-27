//! The types of what `limentin status` shows.

use std::net::SocketAddr;

use limentin_cache::CacheStatus;
use limentin_calls::WebRtcStatus;
use limentin_devices::MqttStatus;
use limentin_dns::{DnsStatus, SiteStatus};
use limentin_models::{AiStatus, McpStatus};
use limentin_tunnels::ForwardProxyStatus;
use limentin_upstream::PoolStatus;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Status {
  pub certificates: Vec<CertificateStatus>,
  /// Addresses with TLS.
  pub tls: Vec<TlsStatus>,
  pub virtual_servers: Vec<VirtualServerStatus>,
  pub pools: Vec<PoolStatus>,
  pub caches: Vec<CacheStatus>,
  pub sign_ins: Vec<SignInStatus>,
  pub filters: Vec<FilterStatus>,
  /// Addresses for calls.
  pub webrtc: Vec<WebRtcStatus>,
  pub forward_proxies: Vec<ForwardProxyStatus>,
  /// Connected devices.
  pub mqtt: Vec<MqttStatus>,
  /// Models, and servers with tools.
  pub ai: Vec<AiStatus>,
  pub mcp: Vec<McpStatus>,
  pub dns: Vec<DnsStatus>,
  /// Places that clients are sent to, by their DNS answers.
  pub sites: Vec<SiteStatus>,
}

#[derive(Debug, Serialize)]
pub struct SignInStatus {
  pub name: String,
  pub issuer: String,
  /// How many people are signed in, counting each browser.
  pub sessions: usize,
}

/// A filter for attacks, with its requests so far.
#[derive(Debug, Serialize)]
pub struct FilterStatus {
  pub name: String,
  pub mode: &'static str,
  pub rules: usize,
  /// Of its API.
  pub operations: usize,
  pub clean: u64,
  pub found: u64,
  pub refused: u64,
  pub unread: u64,
  /// Those that waited too long.
  pub late: u64,
}

#[derive(Debug, Serialize)]
pub struct CertificateStatus {
  pub name: String,
  pub hosts: Vec<String>,
  pub issuer: String,
  /// Such as `ML-DSA-65` or `P-256`.
  pub key: String,
  pub post_quantum: bool,
  pub days_left: u64,
  pub ends_soon: bool,
}

#[derive(Debug, Serialize)]
pub struct TlsStatus {
  pub address: SocketAddr,
  pub connections: u64,
  /// Those whose keys a quantum computer can't find.
  pub post_quantum: u64,
  /// Whether clients can use HTTP/3 here.
  pub http3: bool,
}

#[derive(Debug, Serialize)]
pub struct VirtualServerStatus {
  pub name: String,
  /// `http`, or `tcp` and `udp` for streams.
  pub protocol: &'static str,
  pub listen: Vec<SocketAddr>,
  /// `up`, `off`, or `down` when a pool it needs has no server.
  pub state: &'static str,
  pub active: usize,
  pub requests: u64,
  pub refused: u64,
}
