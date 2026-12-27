//! What a client asks, read from the bytes that it sent.

use std::net::IpAddr;
use std::str::FromStr;

use domain::base::iana::{Class, Opcode, Rcode};
use domain::base::opt::ClientSubnet;
use domain::base::{Header, Message, Name, Rtype, ToName};

/// The most that we send over UDP: larger packets get lost in parts of the internet (RFC 9715).
pub const LARGEST_DATAGRAM: usize = 1232;
/// What a client can take that says nothing.
const OLD_DATAGRAM: usize = 512;
/// Everything before the question.
pub const HEAD: usize = 12;

#[derive(Clone, Debug)]
pub struct Asked {
  pub id: u16,
  /// In the format of DNS, with the letters as the client wrote them. It wants them back like that.
  pub name: Vec<u8>,
  /// The same in small letters.
  pub key: Vec<u8>,
  pub rtype: Rtype,
  pub wants_recursion: bool,
  pub wants_authentic: bool,
  pub no_checks: bool,
  pub extended: Option<Extended>,
}

/// EDNS, the longer form of DNS that almost everybody speaks (RFC 6891).
#[derive(Clone, Copy, Debug)]
pub struct Extended {
  pub size: u16,
  pub version: u8,
  /// Whether signatures are welcome.
  pub dnssec: bool,
  /// The network that a resolver asks for (RFC 7871).
  pub subnet: Option<ClientSubnet>,
}

/// Why there is no question.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Unread {
  /// Whoever sent this must not get an answer, or two servers could talk forever.
  Silence,
  Say(Vec<u8>),
}

impl Asked {
  /// # Errors
  /// With the answer for whoever sent something else than one question.
  pub fn read(bytes: &[u8]) -> Result<Self, Unread> {
    let message = Message::from_slice(bytes).map_err(|_| Unread::Silence)?;
    let header = message.header();
    if header.qr() {
      return Err(Unread::Silence);
    }
    let say = |code| Unread::Say(only_code(header, code));
    if header.opcode() != Opcode::QUERY {
      return Err(say(Rcode::NOTIMP));
    }
    let question = message.sole_question();
    let question = question.map_err(|_| say(Rcode::FORMERR))?;
    if question.qclass() != Class::IN {
      return Err(say(Rcode::REFUSED));
    }
    let extended = message.opt().map(|opt| Extended {
      size: opt.udp_payload_size(),
      version: opt.version(),
      dnssec: opt.dnssec_ok(),
      subnet: opt.opt().client_subnet(),
    });
    if extended.is_none() && message.header_counts().arcount() > 0 && !is_whole(message) {
      return Err(say(Rcode::FORMERR));
    }
    let name: Name<Vec<u8>> = question.qname().to_name();
    let key: Name<Vec<u8>> = question.qname().to_canonical_name();
    Ok(Self {
      id: header.id(),
      name: name.into_octets(),
      key: key.into_octets(),
      rtype: question.qtype(),
      wants_recursion: header.rd(),
      wants_authentic: header.ad(),
      no_checks: header.cd(),
      extended,
    })
  }

  /// The question for a name as people write it, and a type such as `AAAA`.
  #[must_use]
  pub fn new(name: &str, rtype: &str) -> Option<Self> {
    let name = Name::<Vec<u8>>::from_str(name).ok()?;
    Some(Self {
      id: 0,
      key: name.to_canonical_name::<Vec<u8>>().into_octets(),
      name: name.into_octets(),
      rtype: Rtype::from_str(rtype).ok()?,
      wants_recursion: true,
      wants_authentic: false,
      no_checks: false,
      extended: None,
    })
  }

  /// As people write it, in small letters and without the dot at the end.
  #[must_use]
  pub fn host(&self) -> String {
    text_of(&self.key)
  }

  /// Whether only other DNS servers have a reason to ask this, such as for a copy of a zone.
  #[must_use]
  pub fn is_for_servers(&self) -> bool {
    (128..=254).contains(&self.rtype.to_int()) || self.rtype == Rtype::OPT
  }

  pub fn wants_signatures(&self) -> bool {
    self.extended.is_some_and(|extended| extended.dnssec)
  }

  /// The network that the answer is for, if a resolver says so.
  #[must_use]
  pub fn subnet(&self) -> Option<IpAddr> {
    let subnet = self.extended?.subnet?;
    // Without a prefix it only says that the resolver tells nobody.
    (subnet.source_prefix_len() > 0).then(|| subnet.addr())
  }

  /// How long an answer over UDP can be.
  #[must_use]
  pub fn largest_datagram(&self) -> usize {
    let size = self
      .extended
      .map_or(0, |extended| usize::from(extended.size));
    size.clamp(OLD_DATAGRAM, LARGEST_DATAGRAM)
  }
}

/// Whether all records can be read.
fn is_whole(message: &Message<[u8]>) -> bool {
  let additional = message.additional();
  additional.is_ok_and(|mut records| records.all(|record| record.is_ok()))
}

pub fn text_of(name: &[u8]) -> String {
  let name = Name::from_slice(name);
  name.map(ToString::to_string).unwrap_or_default()
}

fn only_code(asked: Header, code: Rcode) -> Vec<u8> {
  let mut header = Header::new();
  header.set_id(asked.id());
  header.set_opcode(asked.opcode());
  header.set_rd(asked.rd());
  header.set_qr(true);
  header.set_rcode(code);
  let mut bytes = header.as_slice().to_vec();
  bytes.resize(HEAD, 0);
  bytes
}

#[cfg(test)]
pub mod tests {
  use domain::base::MessageBuilder;

  use super::*;

  /// As a resolver asks.
  pub fn question(name: &str, rtype: Rtype, subnet: Option<&str>) -> Vec<u8> {
    let mut builder = MessageBuilder::new_vec();
    builder.header_mut().set_id(77);
    builder.header_mut().set_rd(true);
    let mut builder = builder.question();
    let name = Name::<Vec<u8>>::from_str(name).expect("a name");
    builder.push((name, rtype)).expect("room");
    let mut builder = builder.additional();
    let opt = builder.opt(|opt| {
      opt.set_udp_payload_size(4096);
      if let Some((address, prefix)) = subnet.and_then(|subnet| subnet.split_once('/')) {
        let address = address.parse().expect("an address");
        opt.client_subnet(prefix.parse().expect("a number"), 0, address)?;
      }
      Ok(())
    });
    opt.expect("room");
    builder.finish()
  }

  pub fn asked(name: &str, rtype: Rtype) -> Asked {
    Asked::read(&question(name, rtype, None)).expect("a question")
  }

  #[test]
  fn reads_what_a_resolver_asks() {
    let bytes = question("wWw.Example.com", Rtype::AAAA, Some("192.0.2.0/24"));
    let asked = Asked::read(&bytes).expect("a question");
    assert_eq!((asked.id, asked.rtype), (77, Rtype::AAAA));
    assert_eq!(asked.host(), "www.example.com");
    assert_eq!(text_of(&asked.name), "wWw.Example.com");
    assert_eq!(asked.subnet(), "192.0.2.0".parse().ok());
    assert_eq!(asked.largest_datagram(), LARGEST_DATAGRAM);
    assert!(asked.wants_recursion && !asked.wants_signatures());
    let bytes = question("a.test", Rtype::A, Some("0.0.0.0/0"));
    assert_eq!(Asked::read(&bytes).expect("a question").subnet(), None);
  }

  #[test]
  fn nothing_that_is_cut_or_changed_does_harm() {
    let good = question("www.example.com", Rtype::HTTPS, Some("192.0.2.0/24"));
    for length in 0..good.len() {
      let cut = good.get(..length).expect("a part");
      match Asked::read(cut) {
        Err(Unread::Silence) => assert!(length < HEAD, "{length}"),
        Err(Unread::Say(answer)) => assert_eq!(answer.get(3), Some(&1), "{length}"),
        Ok(_) => panic!("{length} bytes are not all of it"),
      }
    }
    for place in 0..good.len() {
      for value in [0, 0x3f, 0x40, 0xc0, 0xff] {
        let mut bad = good.clone();
        *bad.get_mut(place).expect("a byte") = value;
        // Whatever comes out, it comes out.
        let _ = Asked::read(&bad).map(|asked| (asked.host(), asked.subnet()));
      }
    }
  }

  #[test]
  fn says_what_it_does_not_do() {
    let code = |change: fn(&mut Vec<u8>)| {
      let mut bytes = question("a.test", Rtype::A, None);
      change(&mut bytes);
      match Asked::read(&bytes) {
        Err(Unread::Say(answer)) => answer.get(3).map(|byte| byte & 15),
        Err(Unread::Silence) => None,
        Ok(_) => Some(0),
      }
    };
    let set = |bytes: &mut Vec<u8>, place: usize, value: u8| {
      *bytes.get_mut(place).expect("a byte") = value;
    };
    assert_eq!(code(|_| {}), Some(0));
    // An answer, which nobody asked for.
    assert_eq!(code(|bytes| set_bit(bytes, 2, 0x80)), None);
    // NOTIFY, no question, two questions, and the class CHAOS.
    assert_eq!(code(|bytes| set_bit(bytes, 2, 0x20)), Some(4));
    assert_eq!(code(|bytes| set_to(bytes, 5, 0)), Some(1));
    assert_eq!(code(|bytes| set_to(bytes, 5, 2)), Some(1));
    assert_eq!(code(|bytes| set_to(bytes, 23, 3)), Some(5));
    let mut bytes = Vec::from([0; 4]);
    set(&mut bytes, 0, 1);
    assert_eq!(Asked::read(&bytes).expect_err("too short"), Unread::Silence);
  }

  fn set_bit(bytes: &mut [u8], place: usize, bit: u8) {
    *bytes.get_mut(place).expect("a byte") |= bit;
  }

  fn set_to(bytes: &mut [u8], place: usize, value: u8) {
    *bytes.get_mut(place).expect("a byte") = value;
  }
}
