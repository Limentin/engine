//! A `WebRTC` call for the logs, once it is over.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use limentin_base::Name;
use limentin_calls::label;
use limentin_config::Field;
use limentin_expression::Facts;
use limentin_upstream::{Dial, Taken};
use limentin_webrtc::{End, Host, Report};
use tokio::net::UdpSocket;

use crate::facts::{look_up, milliseconds};
use crate::gateway::Gateway;
use crate::snapshot::Snapshot;

/// How a call began, for the end of it.
#[derive(Clone)]
pub struct Start {
  pub virtual_server: Option<Name>,
  pub route: Option<String>,
  pub request_id: String,
  pub client: IpAddr,
  pub port: u16,
}

/// Whoever is responsible for a call while it lasts.
pub struct Keeper {
  pub gateway: Weak<Gateway>,
  /// Its place on the server, which can't leave before.
  pub _taken: Arc<Taken>,
  pub dial: Dial,
  pub start: Start,
}

impl Host for Keeper {
  fn dial(&self, server: SocketAddr, client: SocketAddr) -> io::Result<UdpSocket> {
    self.dial.open_udp(server, Some(client))
  }

  fn is_over(&self, report: &Report) {
    let Some(gateway) = self.gateway.upgrade() else {
      return;
    };
    let snapshot = gateway.snapshot();
    let logs = &snapshot.observer.logs;
    if !logs.is_empty() {
      let over = Over {
        start: &self.start,
        report,
        snapshot: &snapshot,
      };
      logs.write(&over, self.start.virtual_server.as_ref());
    }
  }
}

/// A call as the logs see it.
struct Over<'a> {
  start: &'a Start,
  report: &'a Report,
  snapshot: &'a Snapshot,
}

fn end_name(end: Option<End>) -> &'static str {
  match end {
    None => "",
    Some(End::Closed) => "closed",
    Some(End::Silent) => "silent",
    Some(End::Left) => "left",
  }
}

fn worst_jitter(report: &Report) -> Option<Duration> {
  let streams = report.from_client.iter().chain(&report.to_client);
  streams.filter_map(|stream| stream.jitter).max()
}

impl Facts for Over<'_> {
  fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
    let (start, report) = (self.start, self.report);
    let [from_client, to_client] = report.sums();
    let number = |number: u64| Cow::Owned(number.to_string());
    let time = |time: Duration| Cow::Owned(milliseconds(time));
    Some(match field {
      Field::VirtualServer => Cow::Borrowed(start.virtual_server.as_ref()?.as_str()),
      Field::Route => Cow::Borrowed(start.route.as_deref()?),
      Field::Protocol => Cow::Borrowed("webrtc"),
      Field::Client => Cow::Owned(start.client.to_string()),
      Field::Port => Cow::Owned(start.port.to_string()),
      Field::RequestId => Cow::Borrowed(&start.request_id),
      Field::Server => Cow::Borrowed(&report.server),
      Field::Duration => time(report.time),
      Field::BytesReceived => number(from_client.bytes),
      Field::BytesSent => number(to_client.bytes),
      Field::Finished => Cow::Borrowed(if report.end == Some(End::Left) {
        "no"
      } else {
        "yes"
      }),
      // A call has none, but one log can be for requests too. Without any way it never began.
      Field::Status => Cow::Borrowed(if report.paths > 0 { "200" } else { "499" }),
      Field::CallId => Cow::Owned(label(report.id)),
      Field::CallPackets => number(from_client.packets + to_client.packets),
      Field::CallLost => number(from_client.lost + to_client.lost),
      Field::CallLate => number(from_client.late + to_client.late),
      Field::CallJitter => time(worst_jitter(report)?),
      Field::CallClientTime => time(report.time_to_client?),
      Field::CallServerTime => time(report.time_to_server?),
      Field::CallEnd => Cow::Borrowed(end_name(report.end)),
      Field::Time(_) | Field::Table(_) | Field::Split(_) | Field::Counter(_) => {
        look_up(self.snapshot, field, self)?
      }
      _ => return None,
    })
  }
}
