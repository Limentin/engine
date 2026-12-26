//! One device: what rules and logs can know about it.

use std::borrow::Cow;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use http::StatusCode;
use limentin_access::name_in;
use limentin_base::Name;
use limentin_config::Field;
use limentin_expression::Facts;
use limentin_mqtt::{Carried, Connect, End, Refused, Version};
use serde_json::{Value, json};

use crate::{Caller, House, Kept, Numbers, Rooms, Service, count};

/// When it goes, the connection is over, and the logs hear about it.
pub struct Visit {
  house: Arc<dyn House>,
  kept: Arc<Kept>,
  name: Name,
  caller: Caller,
  pub(crate) client: String,
  version: Option<Version>,
  pub(crate) user: Option<String>,
  /// What a token says.
  pub(crate) claims: Option<Value>,
  group: Option<(Name, Arc<Numbers>)>,
  pub(crate) server: Option<String>,
  pub(crate) server_time: Option<Duration>,
  refusal: Option<&'static str>,
  carried: Option<Carried>,
  started: Instant,
  request_id: OnceLock<String>,
  random: OnceLock<u32>,
}

impl Drop for Visit {
  fn drop(&mut self) {
    if let Some((_, numbers)) = &self.group {
      numbers.active.fetch_sub(1, Ordering::Relaxed);
    }
    if let Some(reason) = self.refusal {
      count(&self.kept.refusals, reason);
    }
    if let Some(carried) = &self.carried {
      count(&self.kept.ends, carried.end.name());
    }
    if let Some(rooms) = self.house.rooms() {
      rooms.is_over(self);
    }
  }
}

impl Visit {
  pub(crate) fn new(service: &Service, house: Arc<dyn House>, caller: Caller) -> Self {
    Self {
      house,
      kept: Arc::clone(&service.kept),
      name: service.config.name.clone(),
      caller,
      client: String::new(),
      version: None,
      user: None,
      claims: None,
      group: None,
      server: None,
      server_time: None,
      refusal: None,
      carried: None,
      started: Instant::now(),
      request_id: OnceLock::new(),
      random: OnceLock::new(),
    }
  }

  /// Of the config's `[[mqtt]]`.
  #[must_use]
  pub fn name(&self) -> &Name {
    &self.name
  }

  pub(crate) fn caller(&self) -> &Caller {
    &self.caller
  }

  pub(crate) fn elapsed(&self) -> Duration {
    self.started.elapsed()
  }

  pub(crate) fn has_said(&mut self, connect: &Connect) {
    self.client.clone_from(&connect.client);
    self.version = Some(connect.version);
    self.user.clone_from(&connect.user);
  }

  pub(crate) fn joins(&mut self, group: &Name) -> Arc<Numbers> {
    let numbers = self.kept.group(group);
    numbers.active.fetch_add(1, Ordering::Relaxed);
    numbers.connections.fetch_add(1, Ordering::Relaxed);
    self.group = Some((group.clone(), Arc::clone(&numbers)));
    numbers
  }

  pub(crate) fn is_refused(&mut self, why: Refused) {
    self.refusal = Some(why.name());
  }

  /// It never said who it is.
  pub(crate) fn said_nonsense(&mut self) {
    self.refusal = Some("malformed");
  }

  pub(crate) fn was_carried(&mut self, carried: Carried) {
    self.carried = Some(carried);
  }

  /// In the numbers of HTTP, so that logs can tell success from failure.
  fn status(&self) -> StatusCode {
    match self.refusal {
      Some("version" | "client name" | "malformed") => StatusCode::BAD_REQUEST,
      Some("sign-in" | "sign-in method") => StatusCode::UNAUTHORIZED,
      Some("not allowed") => StatusCode::FORBIDDEN,
      Some("too fast" | "too many") => StatusCode::TOO_MANY_REQUESTS,
      Some(_) => StatusCode::SERVICE_UNAVAILABLE,
      None => match self.carried.as_ref().map(|carried| carried.end) {
        Some(End::Broker) => StatusCode::BAD_GATEWAY,
        Some(End::Bad(_)) => StatusCode::FORBIDDEN,
        _ => StatusCode::OK,
      },
    }
  }

  fn end(&self) -> Option<&'static str> {
    let carried = self.carried.as_ref();
    self
      .refusal
      .or_else(|| carried.map(|carried| carried.end.name()))
  }

  fn id(&self) -> &str {
    let new = || format!("{:032x}", fastrand::u128(..));
    self.request_id.get_or_init(new)
  }

  fn bytes(&self) -> (u64, u64) {
    let carried = self.carried.as_ref();
    carried.map_or((0, 0), |carried| (carried.received, carried.sent))
  }

  fn address(&self) -> String {
    self.caller.client.ip().to_canonical().to_string()
  }

  /// For somebody who looks for an error.
  #[must_use]
  pub fn picture(&self) -> Value {
    let (received, sent) = self.bytes();
    json!({
      "id": self.id(),
      "client": self.caller.client.to_string(),
      "mqtt": self.name.as_str(),
      "protocol": self.caller.protocol,
      "mqtt_client": self.client,
      "version": self.version.map(Version::name),
      "user": self.user,
      "group": self.group.as_ref().map(|(name, _)| name.as_str()),
      "server": self.server,
      "end": self.end(),
      "bytes_received": received,
      "bytes_sent": sent,
      "milliseconds": self.started.elapsed().as_millis(),
    })
  }
}

/// A device as one config sees it.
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
      Field::Protocol => Cow::Borrowed(caller.protocol),
      Field::Client => Cow::Owned(visit.address()),
      Field::User => Cow::Borrowed(visit.user.as_deref()?),
      Field::Token(path) => Cow::Owned(name_in(visit.claims.as_ref()?, path)?),
      Field::MqttClient => Cow::Borrowed(visit.client.as_str()),
      Field::MqttVersion => Cow::Borrowed(visit.version?.name()),
      Field::MqttGroup => Cow::Borrowed(visit.group.as_ref()?.0.as_str()),
      Field::MqttEnd => Cow::Borrowed(visit.end()?),
      Field::Refusal => Cow::Borrowed(visit.refusal?),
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
      Field::Status => Cow::Owned(visit.status().as_u16().to_string()),
      Field::Server => Cow::Borrowed(visit.server.as_deref()?),
      Field::ServerTime => Cow::Owned(milliseconds(visit.server_time?)),
      Field::Duration => Cow::Owned(milliseconds(visit.started.elapsed())),
      Field::BytesSent => Cow::Owned(visit.bytes().1.to_string()),
      Field::BytesReceived => Cow::Owned(visit.bytes().0.to_string()),
      Field::Finished => yes(visit.end() == Some("done")),
      // The config keeps them out of rules here, but one log can be for all.
      _ => return None,
    })
  }
}
