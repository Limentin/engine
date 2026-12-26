use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use limentin_base::Name;
use limentin_expression::{Condition, Template};

use crate::Share;

/// Where a line about each request goes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessLog {
  pub to: LogTarget,
  pub format: LogFormat,
  /// It can ask for everything, also for the answer and how long it took.
  pub when: Option<Condition>,
  pub share: Share,
  /// Empty: all of them, and also requests that no virtual server takes.
  pub virtual_servers: Vec<Name>,
  /// Lowercase names of headers, cookies and values of a query that nobody should read.
  pub mask: Vec<String>,
  /// One line for each session, instead of one for each request.
  pub sessions: Option<Sessions>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum LogTarget {
  /// The error output, like everything else that the gateway says.
  Console,
  File(PathBuf),
  /// Over UDP.
  Syslog(SocketAddr),
  /// Such as `/dev/log`.
  SyslogSocket(PathBuf),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogFormat {
  Line(Template),
  /// The names of an object, in their order.
  Json(Vec<(String, Template)>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sessions {
  /// Requests with the same value belong together. Without a value, a request has no session.
  pub by: Template,
  /// It ends when nothing came for this long.
  pub idle: Duration,
  /// To remember at the same time. When there are more, the oldest end.
  pub entries: usize,
}

/// Where the traces go, over HTTP as OpenTelemetry describes it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Traces {
  pub pool: Name,
  pub path: String,
  /// Of the requests for which nobody we trust decided before.
  pub share: Share,
  /// How the traces name this gateway.
  pub service: String,
}
