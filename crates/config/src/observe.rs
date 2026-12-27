use std::time::Duration;

use limentin_base::{Level, Name};
use limentin_expression::{Condition, Field, Template};

use crate::{LogTarget, Share};

/// Where a line about each request goes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessLog {
  pub to: LogTarget,
  /// Of a file whose name depends on the request.
  pub file: Option<Template>,
  pub writing: Writing,
  /// Only for syslog.
  pub severity: Level,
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

/// Where messages about the gateway and about failed requests go.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErrorLog {
  pub to: LogTarget,
  pub writing: Writing,
  /// Nothing that matters less.
  pub level: Level,
  pub json: bool,
  /// Empty: all of them, and what the gateway says about itself.
  pub virtual_servers: Vec<Name>,
  /// Only for messages about requests.
  pub when: Option<Condition>,
}

/// What a message about a request may say.
pub const REQUEST_ERROR: [Field; 9] = [
  Field::Client,
  Field::Method,
  Field::SentTarget,
  Field::Version,
  Field::Host,
  Field::Status,
  Field::Refusal,
  Field::Server,
  Field::RequestId,
];

/// How lines get to their target. All logs with the same target have the same.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Writing {
  pub way: Way,
  /// The number of the facility, and the name of the program, for syslog.
  pub facility: u8,
  pub tag: String,
}

/// As in a config that says nothing about it.
impl Default for Writing {
  fn default() -> Self {
    Self {
      way: Way::Thread {
        queue: 10_000,
        flush: Duration::from_millis(200),
        gzip: None,
      },
      facility: 16,
      tag: "limentin".to_owned(),
    }
  }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Way {
  /// Whoever has a line writes it and waits for that.
  AtOnce,
  /// A thread writes them, and nobody waits.
  Thread {
    /// The most lines that wait.
    queue: usize,
    /// The longest that one waits.
    flush: Duration,
    /// How much a file is packed, from 1 to 9.
    gzip: Option<u32>,
  },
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
