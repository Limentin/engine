//! The first message of a device (section 3.1).

use bytes::{BufMut, Bytes, BytesMut};

use crate::bytes::{Reader, packet, put_binary, put_length};
use crate::packets::Bad;
use crate::properties::{AUTHENTICATION_METHOD, OF_CONNECT, OF_WILL, Properties};
use crate::topics::is_topic;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Version {
  V3,
  V5,
}

impl Version {
  #[must_use]
  pub fn name(self) -> &'static str {
    match self {
      Self::V3 => "3.1.1",
      Self::V5 => "5.0",
    }
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Connect {
  pub version: Version,
  /// Whether the broker forgets what it kept for this client.
  pub clean: bool,
  /// In seconds. 0: it may be silent for ever.
  pub keep_alive: u16,
  /// Empty: the broker makes a name up.
  pub client: String,
  /// What the broker says when the client is gone without a goodbye.
  pub will: Option<Will>,
  pub user: Option<String>,
  pub password: Option<Bytes>,
  properties: Bytes,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Will {
  pub topic: String,
  payload: Bytes,
  qos: u8,
  retain: bool,
  properties: Bytes,
}

const CLEAN: u8 = 0x02;
const WILL: u8 = 0x04;
const WILL_RETAIN: u8 = 0x20;
const PASSWORD: u8 = 0x40;
const USER: u8 = 0x80;

impl Connect {
  /// Reads everything after the length of the packet.
  ///
  /// # Errors
  /// When it isn't exactly what the standard describes, and `Bad::VERSION` for a version that this
  /// gateway doesn't know.
  pub fn read(body: &[u8]) -> Result<Self, Bad> {
    let mut reader = Reader(body);
    let name = reader.binary()?;
    // The old name of MQTT 3.1, whose rules about names of clients are others.
    if name == b"MQIsdp" {
      return Err(Bad::VERSION);
    }
    if name != b"MQTT" {
      return Err(Bad::malformed("it doesn't speak MQTT"));
    }
    let version = match reader.byte()? {
      4 => Version::V3,
      5 => Version::V5,
      _ => return Err(Bad::VERSION),
    };
    let flags = reader.byte()?;
    let has = |flag: u8| flags & flag != 0;
    let qos = (flags >> 3) & 3;
    if has(0x01) || qos == 3 || (!has(WILL) && (qos != 0 || has(WILL_RETAIN))) {
      return Err(Bad::malformed("flags that can't be together"));
    }
    if version == Version::V3 && has(PASSWORD) && !has(USER) {
      return Err(Bad::malformed("a password without a user"));
    }
    let keep_alive = reader.short()?;
    let properties = |reader: &mut Reader<'_>, allowed| match version {
      Version::V3 => Ok(Bytes::new()),
      Version::V5 => Properties::read(reader, allowed)
        .map(|properties| Bytes::copy_from_slice(properties.bytes())),
    };
    let own = properties(&mut reader, OF_CONNECT)?;
    let client = reader.text()?.to_owned();
    let will = if has(WILL) {
      let properties = properties(&mut reader, OF_WILL)?;
      let topic = reader.text()?;
      if !is_topic(topic) {
        return Err(Bad::malformed("the topic of the will isn't one"));
      }
      Some(Will {
        topic: topic.to_owned(),
        payload: Bytes::copy_from_slice(reader.binary()?),
        qos,
        retain: has(WILL_RETAIN),
        properties,
      })
    } else {
      None
    };
    let user = has(USER).then(|| reader.text().map(str::to_owned));
    let user = user.transpose()?;
    let password = has(PASSWORD).then(|| reader.binary().map(Bytes::copy_from_slice));
    let password = password.transpose()?;
    reader.end()?;
    Ok(Self {
      version,
      clean: has(CLEAN),
      keep_alive,
      client,
      will,
      user,
      password,
      properties: own,
    })
  }

  /// Whether it wants to sign in with more than one message (section 4.12).
  #[must_use]
  pub fn has_own_sign_in(&self) -> bool {
    Properties::known(&self.properties).has(AUTHENTICATION_METHOD)
  }

  /// The whole packet.
  #[must_use]
  pub fn write(&self) -> Bytes {
    let mut body = BytesMut::new();
    let is_new = self.version == Version::V5;
    put_binary(&mut body, b"MQTT");
    body.put_u8(if is_new { 5 } else { 4 });
    let will = self.will.as_ref();
    let will_flags = will.map_or(0, |will| {
      WILL | will.qos << 3 | if will.retain { WILL_RETAIN } else { 0 }
    });
    let flag = |is: bool, flag: u8| if is { flag } else { 0 };
    body.put_u8(
      flag(self.clean, CLEAN)
        | will_flags
        | flag(self.user.is_some(), USER)
        | flag(self.password.is_some(), PASSWORD),
    );
    body.put_u16(self.keep_alive);
    if is_new {
      put_length(&mut body, self.properties.len());
      body.put_slice(&self.properties);
    }
    put_binary(&mut body, self.client.as_bytes());
    if let Some(will) = will {
      if is_new {
        put_length(&mut body, will.properties.len());
        body.put_slice(&will.properties);
      }
      put_binary(&mut body, will.topic.as_bytes());
      put_binary(&mut body, &will.payload);
    }
    if let Some(user) = &self.user {
      put_binary(&mut body, user.as_bytes());
    }
    if let Some(password) = &self.password {
      put_binary(&mut body, password);
    }
    packet(0x10, &body).freeze()
  }
}

#[cfg(test)]
pub mod tests {
  use super::*;

  pub const NEW: &[u8] = b"\0\x04MQTT\x05\xee\0\x3c\x05\x11\0\0\0\x0a\0\x02ab\
    \x02\x01\x01\0\x03a/b\0\x01x\0\x01u\0\x01p";
  const OLD: &[u8] = b"\0\x04MQTT\x04\x02\0\x3c\0\x02ab";

  #[test]
  fn reads_and_writes_the_same() {
    for body in [NEW, OLD] {
      let connect = Connect::read(body).expect("a good message");
      let whole = connect.write();
      assert_eq!(whole.get(2..), Some(body));
      assert_eq!(connect.client, "ab");
    }
    let connect = Connect::read(NEW).expect("a good message");
    assert_eq!(connect.version, Version::V5);
    assert_eq!(connect.user.as_deref(), Some("u"));
    let will = connect.will.expect("it has one");
    assert_eq!(
      (will.topic.as_str(), will.qos, will.retain),
      ("a/b", 1, true)
    );
  }

  #[test]
  fn refuses_it_cut_at_every_place_and_with_more_behind_it() {
    for body in [NEW, OLD] {
      for end in 0..body.len() {
        let cut = body.get(..end).expect("it is shorter");
        assert!(Connect::read(cut).is_err(), "{end}");
      }
      assert!(Connect::read(&[body, b"x"].concat()).is_err());
    }
  }

  #[test]
  fn refuses_what_has_no_clear_meaning() {
    for (bad, why) in [
      (&b"\0\x04HTTP\x04\x02\0\x3c\0\x02ab"[..], "doesn't speak"),
      (b"\0\x06MQIsdp\x03\x02\0\x3c\0\x02ab", "version"),
      (b"\0\x04MQTT\x06\x02\0\x3c\0\x02ab", "version"),
      (b"\0\x04MQTT\x04\x03\0\x3c\0\x02ab", "flags"),
      (b"\0\x04MQTT\x04\x08\0\x3c\0\x02ab", "flags"),
      (b"\0\x04MQTT\x04\x20\0\x3c\0\x02ab", "flags"),
      (b"\0\x04MQTT\x04\x1c\0\x3c\0\x02ab\0\x01a\0\0", "flags"),
      (b"\0\x04MQTT\x04\x40\0\x3c\0\x02ab\0\x01p", "without a user"),
      (b"\0\x04MQTT\x04\x04\0\x3c\0\x02ab\0\x01#\0\0", "the will"),
      (b"\0\x04MQTT\x04\x02\0\x3c\0\x02a\xff", "UTF-8"),
    ] {
      let error = Connect::read(bad).expect_err(why);
      assert!(error.why.contains(why), "{bad:?}: {}", error.why);
    }
  }
}
