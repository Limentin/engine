//! Where the numbers come from: every part keeps its own, and the gateway shows them all here.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use limentin_access::Access;
use limentin_base::Name;
use limentin_cache::CacheStatus;
use limentin_calls::Doors;
use limentin_config::{Config, FilterMode};
use limentin_devices::Devices;
use limentin_limits::Limiters;
use limentin_models::Models;
use limentin_observe::{Connections, Logs, Requests, Spans};
use limentin_plugin_host::Plugins;
use limentin_quic::{PeerNumbers, SessionNumbers};
use limentin_streams::Dns;
use limentin_tls::Tls;
use limentin_tunnels::ForwardProxies;
use limentin_upstream::Pools;
use limentin_waf::Waf;

use crate::page::page;
use crate::status::{
  CertificateStatus, FilterStatus, SignInStatus, Status, TlsStatus, VirtualServerStatus,
};

/// What is open, all since the start, and what was refused.
pub type Open = (usize, u64, u64);

/// The parts of a gateway at one moment.
pub struct View<'a> {
  pub config: &'a Config,
  pub tls: &'a Tls,
  pub pools: &'a Pools,
  /// Pools that are asked over HTTP/3.
  pub http3_pools: Vec<(&'a str, PeerNumbers)>,
  /// Of a virtual server or a stream.
  pub counters: &'a dyn Fn(&Name) -> Option<Open>,
  pub caches: Vec<CacheStatus>,
  pub access: &'a Access,
  pub waf: &'a Waf,
  pub plugins: &'a Plugins,
  pub limiters: &'a Limiters,
  pub doors: &'a Doors,
  pub proxies: &'a ForwardProxies,
  pub devices: &'a Devices,
  pub models: &'a Models,
  pub dns: &'a Dns,
  pub logs: &'a Logs,
  pub spans: &'a Spans,
  pub requests: Vec<(&'a str, &'a Requests)>,
  pub connections: Vec<(&'a str, &'a Connections)>,
  pub sessions: &'a SessionTotals,
  pub http3: &'a Http3Counts,
  /// Whether clients can use HTTP/3 at an address.
  pub has_http3: &'a dyn Fn(SocketAddr) -> bool,
  /// Datagrams of new clients without a place.
  pub udp_refused: u64,
  /// The other gateways, and whether each is here.
  pub members: Vec<(String, bool)>,
}

/// What all HTTP/3 connections did since the start.
#[derive(Default)]
pub struct Http3Counts {
  pub active: AtomicU64,
  pub connections: AtomicU64,
  /// Because of a limit.
  pub refused: AtomicU64,
  /// Those that had to show their address first.
  pub checked: AtomicU64,
  /// Requests that came with the first packet.
  pub early_requests: AtomicU64,
  /// Changes to another network.
  pub moves: AtomicU64,
  pub sent_packets: AtomicU64,
  pub lost_packets: AtomicU64,
}

/// All `WebTransport` sessions since the start.
#[derive(Default)]
pub struct SessionTotals {
  pub active: AtomicU64,
  pub sessions: AtomicU64,
  pub numbers: Arc<SessionNumbers>,
}

impl View<'_> {
  /// All numbers as Prometheus reads them.
  #[must_use]
  pub fn page(&self) -> String {
    page(self)
  }

  /// What `limentin status` shows.
  #[must_use]
  pub fn status(&self) -> Status {
    let pools = self.pools.status();
    let certificates = self.tls.status().into_iter().map(|one| CertificateStatus {
      name: one.name,
      hosts: one.hosts,
      issuer: one.issuer,
      key: one.key,
      post_quantum: one.post_quantum,
      days_left: one.days_left,
      ends_soon: one.ends_soon,
    });
    let tls = self.config.listeners.iter().filter_map(|listener| {
      let numbers = self.tls.get(listener.address)?.counts.numbers();
      Some(TlsStatus {
        address: listener.address,
        connections: numbers.all,
        post_quantum: numbers.post_quantum,
        http3: (self.has_http3)(listener.address),
      })
    });
    let has_server = |name: &str| {
      pools.iter().any(|pool| {
        pool.name == name
          && pool
            .servers
            .iter()
            .any(|server| !matches!(server.state, "down" | "offline"))
      })
    };
    let numbers = |name: &Name| (self.counters)(name).unwrap_or_default();
    // What belongs to `[[dns]]` is in its own part.
    let streams = self.config.streams.iter().filter(|stream| !stream.dns);
    let streams = streams.map(|stream| {
      let (active, requests, refused) = numbers(&stream.name);
      let pool = stream.pool.as_ref();
      VirtualServerStatus {
        name: stream.name.to_string(),
        protocol: stream.protocol.name(),
        listen: stream.listen.clone(),
        state: match (stream.enabled, pool.map(|pool| has_server(pool.as_str()))) {
          (false, _) => "off",
          (true, Some(false)) => "down",
          _ => "up",
        },
        active,
        requests,
        refused,
      }
    });
    let virtual_servers = self
      .config
      .virtual_servers
      .iter()
      .map(|server| {
        let (active, requests, refused) = numbers(&server.name);
        VirtualServerStatus {
          name: server.name.to_string(),
          protocol: "http",
          listen: server.listen.clone(),
          state: if !server.enabled {
            "off"
          } else if server
            .routes
            .iter()
            .filter_map(|route| route.pool.as_ref())
            .all(|pool| has_server(pool.as_str()))
          {
            "up"
          } else {
            "down"
          },
          active,
          requests,
          refused,
        }
      })
      .chain(streams)
      .collect();
    let sign_ins = self.config.sign_ins.iter().filter_map(|one| {
      Some(SignInStatus {
        name: one.name.to_string(),
        issuer: one.issuer.address.clone(),
        sessions: self.access.sign_ins.get(&one.name)?.it.count(),
      })
    });
    let filters = self.config.filters.iter().filter_map(|one| {
      let part = self.waf.filters.get(&one.name)?;
      let (rules, operations) = part.it.size();
      let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
      Some(FilterStatus {
        name: one.name.to_string(),
        mode: match one.mode {
          FilterMode::Watch => "watch",
          FilterMode::Block => "block",
        },
        rules,
        operations,
        clean: read(&part.counts.clean),
        found: read(&part.counts.found),
        refused: read(&part.counts.refused),
        unread: read(&part.counts.unread),
        late: read(&part.counts.late),
      })
    });
    Status {
      filters: filters.collect(),
      sign_ins: sign_ins.collect(),
      caches: self.caches.clone(),
      webrtc: self.doors.status(),
      forward_proxies: self.proxies.status(),
      mqtt: self.devices.status(),
      ai: self.models.status(),
      mcp: self.models.status_of_tools(),
      dns: self.dns.servers.status(),
      sites: self.dns.status(self.config, self.pools),
      certificates: certificates.collect(),
      tls: tls.collect(),
      virtual_servers,
      pools,
    }
  }
}
