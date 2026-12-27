//! Answers as bytes: once without what differs between clients, and then finished for one of them.

use std::borrow::Cow;

use domain::base::iana::{Class, Rcode};
use domain::base::message_builder::{MessageBuilder, StaticCompressor};
use domain::base::opt::ClientSubnet;
use domain::base::rdata::ComposeRecordData;
use domain::base::{Message, Name, ParsedName, Record, Rtype, ToName, Ttl, UnknownRecordData};
use domain::rdata::AllRecordData;

use crate::question::{Asked, HEAD, LARGEST_DATAGRAM};

/// One record. Names inside its data are written out.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Line<'a> {
  pub owner: Cow<'a, [u8]>,
  pub rtype: Rtype,
  pub seconds: u32,
  pub data: Cow<'a, [u8]>,
}

/// An answer before it is bytes.
#[derive(Clone, Debug)]
pub struct Reply<'a> {
  pub code: Rcode,
  /// Whether it comes from a zone of ours.
  pub is_own: bool,
  /// Whether somebody checked the signatures.
  pub is_authentic: bool,
  pub answers: Vec<Line<'a>>,
  pub authority: Vec<Line<'a>>,
  pub additional: Vec<Line<'a>>,
}

impl Reply<'_> {
  pub fn new(code: Rcode) -> Self {
    Self {
      code,
      is_own: false,
      is_authentic: false,
      answers: Vec::new(),
      authority: Vec::new(),
      additional: Vec::new(),
    }
  }

  /// The bytes for everybody who asks the same. `None` if it is longer than any message can be.
  pub fn build(&self, asked: &Asked) -> Option<Vec<u8>> {
    let builder = MessageBuilder::from_target(StaticCompressor::new(Vec::new())).ok()?;
    let mut builder = builder.question();
    let header = builder.header_mut();
    header.set_qr(true);
    header.set_aa(self.is_own);
    header.set_ad(self.is_authentic);
    header.set_rcode(self.code);
    let name = Name::from_slice(&asked.name).ok()?;
    builder.push((name, asked.rtype)).ok()?;
    let mut builder = builder.answer();
    for line in &self.answers {
      builder.push(line.record()?).ok()?;
    }
    let mut builder = builder.authority();
    for line in &self.authority {
      builder.push(line.record()?).ok()?;
    }
    let mut builder = builder.additional();
    for line in &self.additional {
      builder.push(line.record()?).ok()?;
    }
    let bytes = builder.finish().into_target();
    (bytes.len() <= usize::from(u16::MAX) - LARGEST_DATAGRAM).then_some(bytes)
  }
}

type Raw<'a> = Record<&'a Name<[u8]>, UnknownRecordData<&'a [u8]>>;

impl Line<'_> {
  fn record(&self) -> Option<Raw<'_>> {
    let owner = Name::from_slice(&self.owner).ok()?;
    let data = UnknownRecordData::from_octets(self.rtype, &*self.data).ok()?;
    Some(Record::new(
      owner,
      Class::IN,
      Ttl::from_secs(self.seconds),
      data,
    ))
  }
}

/// What we say to those who want to know everything (RFC 8482).
pub const NOT_ALL: &[u8] = b"\x07RFC8482\x00";

impl Asked {
  /// The answer for somebody who wants to know everything about a name, which would be long.
  #[must_use]
  pub fn not_all(&self) -> Option<(Vec<u8>, Rcode)> {
    if self.rtype != Rtype::ANY {
      return None;
    }
    let mut reply = Reply::new(Rcode::NOERROR);
    reply.answers.push(Line {
      owner: Cow::Borrowed(&self.key),
      rtype: Rtype::HINFO,
      seconds: 300,
      data: Cow::Borrowed(NOT_ALL),
    });
    Some((reply.build(self)?, reply.code))
  }
}

/// What a DNS server answered, if it is an answer to this question.
pub fn read_answer(bytes: &[u8], id: u16, asked: &Asked) -> Option<Reply<'static>> {
  let message = Message::from_slice(bytes).ok()?;
  let header = message.header();
  let question = message.sole_question().ok()?;
  let is_same = header.qr()
    && header.id() == id
    && question.qtype() == asked.rtype
    && question.qclass() == Class::IN
    && question.qname().name_eq(Name::from_slice(&asked.key).ok()?);
  if !is_same {
    return None;
  }
  let mut reply = Reply::new(header.rcode());
  reply.is_authentic = header.ad();
  let (_, answers, authority, additional) = message.sections().ok()?;
  for (section, lines) in [
    (answers, &mut reply.answers),
    (authority, &mut reply.authority),
    (additional, &mut reply.additional),
  ] {
    for record in section {
      let record = record.ok()?;
      if record.rtype() == Rtype::OPT || record.class() != Class::IN {
        continue;
      }
      let record = record.into_any_record::<AllRecordData<_, ParsedName<_>>>();
      let record = record.ok()?;
      let mut data = Vec::new();
      record.data().compose_rdata(&mut data).ok()?;
      let owner: Name<Vec<u8>> = record.owner().to_name();
      lines.push(Line {
        owner: Cow::Owned(owner.into_octets()),
        rtype: record.rtype(),
        seconds: record.ttl().as_secs(),
        data: Cow::Owned(data),
      });
    }
  }
  Some(reply)
}

/// Whether the server had more to say than one datagram takes.
#[must_use]
pub fn is_cut(bytes: &[u8]) -> bool {
  Message::from_slice(bytes).is_ok_and(|message| message.header().tc())
}

/// The question for a server. Nothing in it says who asks.
#[must_use]
pub fn ask(asked: &Asked, id: u16) -> Vec<u8> {
  let mut bytes = Vec::with_capacity(HEAD + asked.key.len() + 15);
  bytes.extend(id.to_be_bytes());
  // Recursion is wanted, and so is the word whether signatures were checked.
  bytes.extend([1, if asked.no_checks { 0x30 } else { 0x20 }]);
  bytes.extend([0, 1, 0, 0, 0, 0, 0, 1]);
  bytes.extend(&asked.key);
  bytes.extend(asked.rtype.to_int().to_be_bytes());
  bytes.extend(Class::IN.to_int().to_be_bytes());
  write_extended(&mut bytes, 0, asked.wants_signatures(), None);
  bytes
}

/// What an answer looks like to one client.
#[derive(Clone, Copy, Debug, Default)]
pub struct Finish {
  /// Whether the client may ask for more than our own zones.
  pub can_recurse: bool,
  /// Bytes that the client can take. Without it, all that a message can have.
  pub largest: Option<usize>,
  /// Whether only this network gets this answer.
  pub is_for_subnet: bool,
  /// Tells the client to ask again over TCP.
  pub over_tcp: bool,
}

/// Makes an answer for this client out of one for everybody.
#[must_use]
pub fn finish(mut bytes: Vec<u8>, asked: &Asked, how: Finish) -> Vec<u8> {
  let end = HEAD + asked.name.len() + 4;
  if let Some(place) = bytes.get_mut(HEAD..HEAD + asked.name.len()) {
    place.copy_from_slice(&asked.name);
  }
  let mut opt = Vec::new();
  if let Some(extended) = asked.extended {
    let subnet = extended.subnet.map(|subnet| {
      let source = subnet.source_prefix_len();
      let scope = if how.is_for_subnet { source } else { 0 };
      ClientSubnet::new(source, scope, subnet.addr())
    });
    write_extended(&mut opt, 0, extended.dnssec, subnet);
  }
  let is_long = how
    .largest
    .is_some_and(|largest| bytes.len() + opt.len() > largest);
  let is_cut = how.over_tcp || is_long;
  if is_cut {
    bytes.truncate(end);
  }
  let has_extended = u16::from(!opt.is_empty());
  if let Some(head) = bytes.first_chunk_mut::<HEAD>() {
    let [
      id_0,
      id_1,
      flags,
      more,
      _,
      _,
      an_0,
      an_1,
      ns_0,
      ns_1,
      ar_0,
      ar_1,
    ] = head;
    [*id_0, *id_1] = asked.id.to_be_bytes();
    let bit = |is: bool, bit: u8| if is { bit } else { 0 };
    *flags = (*flags & 0b1111_1100) | bit(is_cut, 2) | bit(asked.wants_recursion, 1);
    // Who doesn't know the word "authentic" doesn't have to see it (RFC 6840).
    let knows_authentic = asked.wants_authentic || asked.wants_signatures();
    *more &= if knows_authentic { 0b0010_1111 } else { 0b1111 };
    *more |= bit(how.can_recurse, 0x80) | bit(asked.no_checks, 0x10);
    if is_cut {
      *more &= !0x20;
      [*an_0, *an_1, *ns_0, *ns_1, *ar_0, *ar_1] = [0; 6];
    }
    let additional = u16::from_be_bytes([*ar_0, *ar_1]).saturating_add(has_extended);
    [*ar_0, *ar_1] = additional.to_be_bytes();
  }
  bytes.extend(opt);
  bytes
}

/// An answer without records.
#[must_use]
pub fn only(code: Rcode, asked: &Asked, how: Finish) -> Vec<u8> {
  let bytes = Reply::new(code).build(asked).unwrap_or_default();
  finish(bytes, asked, how)
}

/// For a client with a newer EDNS than ours (RFC 6891).
#[must_use]
pub fn wrong_version(asked: &Asked) -> Vec<u8> {
  let without = Asked {
    extended: None,
    ..asked.clone()
  };
  let mut bytes = only(Rcode::NOERROR, &without, Finish::default());
  // BADVERS is 16, whose upper bits are in the record.
  write_extended(&mut bytes, 1, asked.wants_signatures(), None);
  if let Some(count) = bytes.get_mut(11) {
    *count = 1;
  }
  bytes
}

fn write_extended(bytes: &mut Vec<u8>, code: u8, dnssec: bool, subnet: Option<ClientSubnet>) {
  let size = u16::try_from(LARGEST_DATAGRAM).unwrap_or(u16::MAX);
  bytes.push(0);
  bytes.extend(Rtype::OPT.to_int().to_be_bytes());
  bytes.extend(size.to_be_bytes());
  bytes.extend([code, 0, if dnssec { 0x80 } else { 0 }, 0]);
  let mut option = Vec::new();
  if let Some(subnet) = subnet {
    let (family, address) = match subnet.addr() {
      std::net::IpAddr::V4(address) => (1_u16, address.octets().to_vec()),
      std::net::IpAddr::V6(address) => (2, address.octets().to_vec()),
    };
    let used = usize::from(subnet.source_prefix_len().div_ceil(8));
    option.extend(8_u16.to_be_bytes());
    option.extend(u16::try_from(used + 4).unwrap_or(0).to_be_bytes());
    option.extend(family.to_be_bytes());
    option.extend([subnet.source_prefix_len(), subnet.scope_prefix_len()]);
    option.extend(address.iter().take(used));
  }
  bytes.extend(u16::try_from(option.len()).unwrap_or(0).to_be_bytes());
  bytes.extend(option);
}

/// The records of an answer, as people write them.
#[must_use]
pub fn records_of(answer: &[u8]) -> Vec<String> {
  let sections = Message::from_slice(answer).ok();
  let sections = sections.and_then(|message| message.sections().ok());
  let records = sections.into_iter().flat_map(|(_, answers, ..)| answers);
  let records = records.filter_map(Result::ok).filter_map(|record| {
    let record = record.into_any_record::<AllRecordData<_, ParsedName<_>>>();
    record.ok().map(|record| record.to_string())
  });
  records.collect()
}

/// How long somebody may keep an answer, in seconds. `None` when it holds nothing to keep.
#[must_use]
pub fn lifetime(answer: &[u8]) -> Option<u32> {
  let message = Message::from_slice(answer).ok()?;
  let (_, answers, authority, _) = message.sections().ok()?;
  let records = answers.chain(authority).filter_map(Result::ok);
  records.map(|record| record.ttl().as_secs()).min()
}
