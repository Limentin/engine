use std::fmt;

use http::StatusCode;

/// Why a client doesn't get where it wants to go.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Refusal {
  /// Nobody can say what it wants.
  Malformed,
  /// Its address isn't one of those that may use the proxy.
  Client,
  /// It has to say who it is, or what it said isn't true.
  SignIn,
  /// Nobody can say now whether it is true.
  NoSignIn,
  /// Nothing allows this destination.
  NotAllowed,
  /// The destination isn't on the internet.
  Private,
  /// A rule or a limit doesn't want it.
  Rule,
  TooMany,
  TooFast,
  /// The name leads nowhere.
  Name,
  Unreachable,
  Timeout,
  /// The next proxy doesn't want it.
  Next,
}

impl Refusal {
  pub const ALL: [Self; 13] = [
    Self::Malformed,
    Self::Client,
    Self::SignIn,
    Self::NoSignIn,
    Self::NotAllowed,
    Self::Private,
    Self::Rule,
    Self::TooMany,
    Self::TooFast,
    Self::Name,
    Self::Unreachable,
    Self::Timeout,
    Self::Next,
  ];

  /// For logs and numbers.
  #[must_use]
  pub fn name(self) -> &'static str {
    match self {
      Self::Malformed => "malformed",
      Self::Client => "client",
      Self::SignIn => "sign-in",
      Self::NoSignIn => "no-sign-in",
      Self::NotAllowed => "not-allowed",
      Self::Private => "private-address",
      Self::Rule => "rule",
      Self::TooMany => "too-many",
      Self::TooFast => "too-fast",
      Self::Name => "name",
      Self::Unreachable => "unreachable",
      Self::Timeout => "timeout",
      Self::Next => "next-proxy",
    }
  }

  #[must_use]
  pub fn status(self) -> StatusCode {
    match self {
      Self::Malformed => StatusCode::BAD_REQUEST,
      Self::SignIn => StatusCode::PROXY_AUTHENTICATION_REQUIRED,
      Self::Client | Self::NotAllowed | Self::Private | Self::Rule => StatusCode::FORBIDDEN,
      Self::TooMany | Self::NoSignIn => StatusCode::SERVICE_UNAVAILABLE,
      Self::TooFast => StatusCode::TOO_MANY_REQUESTS,
      Self::Name | Self::Unreachable | Self::Next => StatusCode::BAD_GATEWAY,
      Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
    }
  }

  /// In the words of the header `Proxy-Status` (RFC 9209), for programs.
  #[must_use]
  pub fn proxy_status(self) -> &'static str {
    match self {
      Self::Malformed => "http_request_error",
      Self::Client | Self::SignIn | Self::NoSignIn | Self::NotAllowed | Self::Rule => {
        "http_request_denied"
      }
      Self::Private => "destination_ip_prohibited",
      Self::TooMany | Self::TooFast => "connection_limit_reached",
      Self::Name => "dns_error",
      Self::Unreachable => "destination_unavailable",
      Self::Timeout => "connection_timeout",
      Self::Next => "proxy_internal_response",
    }
  }
}

impl fmt::Display for Refusal {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Malformed => "this proxy can't read where you want to go",
      Self::Client => "your address may not use this proxy",
      Self::SignIn => "this proxy needs to know who you are",
      Self::NoSignIn => "nobody can check now who you are",
      Self::NotAllowed => "this proxy doesn't go there for you",
      Self::Private => "this proxy doesn't go to private addresses",
      Self::Rule => "a rule of this proxy refuses it",
      Self::TooMany => "this proxy has too many open connections",
      Self::TooFast => "too many connections in a short time",
      Self::Name => "there is no address for this name",
      Self::Unreachable => "nobody can be reached there",
      Self::Timeout => "nobody answered there in time",
      Self::Next => "the next proxy refused it",
    })
  }
}
