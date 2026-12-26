//! What the gateway says itself.

use bytes::{BufMut, Bytes, BytesMut};

use crate::Version;
use crate::bytes::packet;
use crate::packets::Bad;

pub const NOT_ALLOWED: u8 = 0x87;
pub const GOING_AWAY: u8 = 0x8b;
pub const SILENT: u8 = 0x8d;

/// Why a device can't come in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refused {
  Version,
  ClientName,
  Login,
  /// Its way to sign in with more than one message.
  Method,
  NotAllowed,
  /// No broker is there.
  Unavailable,
  TooMany,
  TooFast,
}

impl Refused {
  /// For MQTT 3.1.1 and for 5.0 (sections 3.2.2.3 and 3.2.2.2).
  fn codes(self) -> (u8, u8) {
    match self {
      Self::Version => (1, Bad::VERSION.code),
      Self::ClientName => (2, 0x85),
      Self::Login => (4, 0x86),
      Self::Method => (5, 0x8c),
      Self::NotAllowed => (5, NOT_ALLOWED),
      Self::Unavailable => (3, 0x88),
      Self::TooMany => (3, 0x97),
      Self::TooFast => (3, 0x9f),
    }
  }

  /// For logs and metrics.
  #[must_use]
  pub fn name(self) -> &'static str {
    match self {
      Self::Version => "version",
      Self::ClientName => "client name",
      Self::Login => "sign-in",
      Self::Method => "sign-in method",
      Self::NotAllowed => "not allowed",
      Self::Unavailable => "no broker",
      Self::TooMany => "too many",
      Self::TooFast => "too fast",
    }
  }
}

/// The no to a first message.
#[must_use]
pub fn connack(version: Version, refused: Refused) -> Bytes {
  let (old, new) = refused.codes();
  match version {
    Version::V3 => Bytes::copy_from_slice(&[0x20, 2, 0, old]),
    Version::V5 => Bytes::copy_from_slice(&[0x20, 3, 0, new, 0]),
  }
}

/// Goodbye. MQTT 3.1.1 only knows it from the client to the broker.
pub fn disconnect(version: Version, code: u8) -> Bytes {
  match (version, code) {
    (Version::V3, _) | (_, 0) => Bytes::from_static(&[0xe0, 0]),
    (Version::V5, code) => Bytes::copy_from_slice(&[0xe0, 1, code]),
  }
}

/// Of the kinds 4 to 7, which all look the same.
pub fn answer_to(version: Version, kind: u8, id: u16, code: u8) -> Bytes {
  let mut body = BytesMut::new();
  body.put_u16(id);
  if version == Version::V5 && code != 0 {
    body.put_u8(code);
  }
  packet(kind << 4, &body).freeze()
}
