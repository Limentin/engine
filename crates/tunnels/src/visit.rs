//! One connection through a forward proxy: what rules and logs can know about it.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use http::StatusCode;
use limentin_base::Name;
use limentin_config::{Action, Field};
use limentin_expression::{Facts, Found};
use limentin_forward::{Allowed, Destination, Refusal, find};
use limentin_limits::Passes;
use limentin_limits::caps::{Full, Inside};
use limentin_quic::Counted;
use limentin_stream::{Carried, End};
use serde_json::{Value, json};

use crate::{Caller, House, Kept, Proxy, Rooms};

/// When it goes, the connection is over, and the logs hear about it.
pub struct Visit {
  house: Arc<dyn House>,
  kept: Arc<Kept>,
  name: Name,
  pub(crate) caller: Caller,
  /// `connect`, `connect-udp`, `http`, `socks5` or `transparent`.
  protocol: &'static str,
  pub(crate) user: Option<String>,
  to: Option<Destination>,
  listed_as: String,
  reached: Option<(SocketAddr, Duration)>,
  refusal: Option<Refusal>,
  /// Of the answer to a plain request.
  pub(crate) status: Option<StatusCode>,
  started: Instant,
  /// From the client.
  pub(crate) received: Arc<AtomicU64>,
  pub(crate) sent: u64,
  pub(crate) finished: bool,
  request_id: OnceLock<String>,
  random: OnceLock<u32>,
  pub(crate) passes: Passes,
  inside: Option<(Inside, Counted)>,
}

impl Drop for Visit {
  fn drop(&mut self) {
    let traffic = &self.kept.traffic;
    match (&self.to, self.refusal) {
      (_, Some(why)) => traffic.refused(why),
      (Some(to), None) if self.reached.is_some() => {
        let who = self.user.clone().unwrap_or_else(|| self.client());
        let bytes = (self.received.load(Ordering::Relaxed), self.sent);
        traffic.passed(&who, &to.to_string(), &self.listed_as, bytes);
      }
      _ => {}
    }
    if let Some(rooms) = self.house.rooms() {
      rooms.is_over(self);
    }
  }
}

impl Visit {
  pub(crate) fn new(
    proxy: &Proxy,
    house: Arc<dyn House>,
    caller: Caller,
    protocol: &'static str,
  ) -> Self {
    Self {
      house,
      kept: Arc::clone(&proxy.kept),
      name: proxy.config.name.clone(),
      caller,
      protocol,
      user: None,
      to: None,
      listed_as: String::new(),
      reached: None,
      refusal: None,
      status: None,
      started: Instant::now(),
      received: Arc::default(),
      sent: 0,
      finished: false,
      request_id: OnceLock::new(),
      random: OnceLock::new(),
      passes: Passes::default(),
      inside: None,
    }
  }

  /// Of the forward proxy.
  #[must_use]
  pub fn name(&self) -> &Name {
    &self.name
  }

  fn client(&self) -> String {
    self.caller.client.ip().to_canonical().to_string()
  }

  /// Checks what can be checked before anybody looks at what the client wants.
  pub(crate) fn enter(&mut self, proxy: &Proxy) -> Result<(), Refusal> {
    let client = self.caller.client.ip().to_canonical();
    let config = &proxy.config;
    if !config.clients.iter().any(|one| one.contains(client)) {
      return Err(Refusal::Client);
    }
    let (most, rate) = (config.connections, config.connections_per_second);
    let entered = self.kept.counters.enter(most, rate, Instant::now());
    let inside = entered.map_err(|full| match full {
      Full::TooMany => Refusal::TooMany,
      Full::TooFast => Refusal::TooFast,
    })?;
    let most = config.connections_per_client;
    let counted = self.kept.clients.enter_below(client, most);
    self.inside = Some((inside, counted.ok_or(Refusal::TooMany)?));
    Ok(())
  }

  /// Whether the config lets this client go there.
  pub(crate) fn decide<'p>(
    &mut self,
    rooms: &dyn Rooms,
    proxy: &'p Proxy,
    to: Destination,
    udp: bool,
  ) -> Result<Allowed<'p>, Refusal> {
    let to = &*self.to.insert(to);
    let client = self.caller.client.ip().to_canonical();
    let user = self.user.as_deref();
    let allowed = find(&proxy.config.allow, client, user, to, udp)?;
    self.listed_as.clone_from(&allowed.listed_as);
    self.follow_rules(rooms, proxy)?;
    Ok(allowed)
  }

  /// They can only limit, count and refuse.
  fn follow_rules(&mut self, rooms: &dyn Rooms, proxy: &Proxy) -> Result<(), Refusal> {
    let mut passes = std::mem::take(&mut self.passes);
    let seen = Seen { visit: self, rooms };
    for rule in &proxy.config.rules {
      let mut found = Found::default();
      if let Some(when) = &rule.when
        && !when.holds(&seen, &mut found)
      {
        continue;
      }
      for action in &rule.actions {
        match action {
          Action::Refuse => return Err(Refusal::Rule),
          Action::Count(name) => {
            let counters = &rooms.config().counters;
            rooms.counts().count_for(counters, name, &seen);
          }
          Action::Limit(name) => {
            let asked = passes.ask(rooms.limiters(), name, &seen);
            asked.map_err(|_| Refusal::TooFast)?;
          }
          _ => {}
        }
      }
      if rule.last {
        break;
      }
    }
    self.passes = passes;
    Ok(())
  }

  pub(crate) fn has_reached(&mut self, address: SocketAddr) {
    self.reached = Some((address, self.started.elapsed()));
  }

  pub(crate) fn is_refused(&mut self, why: Refusal) {
    self.refusal = Some(why);
  }

  pub(crate) fn was_carried(&mut self, carried: &Carried) {
    self.received.store(carried.to_server, Ordering::Relaxed);
    self.sent = carried.to_client;
    self.finished = matches!(carried.end, End::Done);
  }

  fn status(&self) -> Option<StatusCode> {
    let reached = self.reached.map(|_| StatusCode::OK);
    let refused = self.refusal.map(Refusal::status);
    refused.or(self.status).or(reached)
  }

  fn id(&self) -> &str {
    let new = || format!("{:032x}", fastrand::u128(..));
    self.request_id.get_or_init(new)
  }

  /// For somebody who looks for an error.
  #[must_use]
  pub fn picture(&self) -> Value {
    json!({
      "id": self.id(),
      "client": self.caller.client.to_string(),
      "forward_proxy": self.name.as_str(),
      "protocol": self.protocol,
      "user": self.user,
      "destination": self.to.as_ref().map(ToString::to_string),
      "listed_as": self.listed_as,
      "server": self.reached.map(|(address, _)| address.to_string()),
      "status": self.status().map(|status| status.as_u16()),
      "refusal": self.refusal.map(Refusal::name),
      "bytes_received": self.received.load(Ordering::Relaxed),
      "bytes_sent": self.sent,
      "finished": self.finished,
      "milliseconds": self.started.elapsed().as_millis(),
    })
  }
}

/// A connection as one config sees it.
#[derive(Clone, Copy)]
pub struct Seen<'a> {
  pub visit: &'a Visit,
  pub rooms: &'a dyn Rooms,
}

fn milliseconds(time: Duration) -> String {
  format!("{:.3}", time.as_secs_f64() * 1000.0)
}

impl Facts for Seen<'_> {
  fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
    let visit = self.visit;
    let caller = &visit.caller;
    let yes = |is: bool| Cow::Borrowed(if is { "yes" } else { "no" });
    let tls = caller.tls.as_ref();
    let identity = tls.and_then(|tls| tls.identity.as_ref());
    Some(match field {
      Field::VirtualServer => Cow::Borrowed(visit.name.as_str()),
      Field::Protocol => Cow::Borrowed(visit.protocol),
      Field::Client => Cow::Owned(visit.client()),
      Field::User => Cow::Borrowed(visit.user.as_deref()?),
      Field::Host => Cow::Owned(visit.to.as_ref()?.host.to_string()),
      Field::DestinationPort => Cow::Owned(visit.to.as_ref()?.port.to_string()),
      Field::Refusal => Cow::Borrowed(visit.refusal?.name()),
      Field::Port => Cow::Owned(caller.local.port().to_string()),
      Field::RequestId => Cow::Borrowed(visit.id()),
      Field::PrivateLink => Cow::Borrowed(caller.private_link.as_deref()?),
      Field::TlsVersion => Cow::Borrowed(tls?.version),
      Field::TlsHost => Cow::Borrowed(tls?.host.as_deref()?),
      Field::TlsAlpn => Cow::Borrowed(tls?.alpn.as_deref()?),
      Field::TlsPostQuantum => yes(tls?.post_quantum),
      Field::TlsClientSubject => Cow::Borrowed(identity?.subject.as_str()),
      Field::TlsClientSerial => Cow::Borrowed(identity?.serial.as_str()),
      Field::TlsClientName => Cow::Borrowed(identity?.name.as_deref()?),
      Field::Random => Cow::Owned(visit.random.get_or_init(|| fastrand::u32(..)).to_string()),
      Field::Time(_) | Field::Table(_) | Field::Split(_) | Field::Counter(_) => {
        self.rooms.look_up(field, self)?
      }
      Field::Status => Cow::Owned(visit.status()?.as_u16().to_string()),
      Field::Server => Cow::Owned(visit.reached?.0.to_string()),
      Field::ServerTime => Cow::Owned(milliseconds(visit.reached?.1)),
      Field::Duration => Cow::Owned(milliseconds(visit.started.elapsed())),
      Field::BytesSent => Cow::Owned(visit.sent.to_string()),
      Field::BytesReceived => Cow::Owned(visit.received.load(Ordering::Relaxed).to_string()),
      Field::Finished => yes(visit.finished),
      // The config keeps them out of rules here, but one log can be for all.
      _ => return None,
    })
  }
}
