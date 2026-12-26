//! Plugins: code of somebody else that takes part in requests and connections. It runs as a
//! WebAssembly component inside the gateway, where it can only do what `wit/plugin.wit` offers, or
//! as a service that is asked over HTTP.

mod body;
mod copy;
mod host;
mod load;
mod service;
mod signature;
mod table;
mod visit;

use std::fmt;
use std::pin::Pin;

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use limentin_base::Name;

pub use load::{Numbers, Plugin, Plugins};
pub use visit::{Change, From, Step, Visit};

pub type Body = UnsyncBoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

/// A request or an answer on its way through a plugin.
pub struct Message {
  pub method: Method,
  /// With the query.
  pub path: String,
  /// Only an answer has one.
  pub status: Option<StatusCode>,
  pub headers: HeaderMap,
  pub body: Body,
  /// Another pool than the one of the route.
  pub pool: Option<Name>,
  /// Whether the body is another one than before.
  pub has_new_body: bool,
}

/// What came of a step.
pub struct Done {
  /// `None` if the step failed and nothing is left to go on with.
  pub message: Option<Message>,
  pub next: Result<Next, Failed>,
}

pub enum Next {
  GoOn,
  /// The plugin wants no other step.
  Leave,
  /// The client gets this instead.
  Answer(Response<Bytes>),
}

/// Why a plugin could not do its work. The log has it already.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Failed(pub String);

impl fmt::Display for Failed {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl std::error::Error for Failed {}

pub type Called<'a> = Pin<Box<dyn Future<Output = Result<Response<Bytes>, String>> + Send + 'a>>;

/// How plugins reach pools, which they don't know themselves.
pub trait Caller: Send + Sync {
  /// Sends a request to a server of the pool, and waits for the whole answer. More than `most`
  /// bytes are an error.
  fn call<'a>(&'a self, pool: &'a Name, request: Request<Bytes>, most: usize) -> Called<'a>;
}

/// The names and values that a config lets a plugin know.
pub type Facts = Vec<(String, String)>;
