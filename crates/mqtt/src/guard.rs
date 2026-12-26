//! What a device may do with its topics. Decisions only: `carry` moves the packets.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};

use crate::answers::{NOT_ALLOWED, answer_to};
use crate::bytes::{Reader, packet, put_binary};
use crate::packets::Bad;
use crate::properties::{
  MAXIMUM_PACKET_SIZE, OF_CONNACK, OF_SUBSCRIBE, Properties, SERVER_KEEP_ALIVE, TOPIC_ALIAS_MAXIMUM,
};
use crate::publish::Publish;
use crate::{Filter, Version};

const PUBACK: u8 = 4;
const PUBREC: u8 = 5;
const PUBCOMP: u8 = 7;
/// Of refused things that wait for the next step of an exchange. Nobody needs so many at once.
const MOST_WAITING: usize = 1000;

/// Where a device may publish, and what it may listen to. `None`: everywhere.
#[derive(Clone, Debug, Default)]
pub struct Rights {
  pub publish: Option<Arc<[Filter]>>,
  pub subscribe: Option<Arc<[Filter]>>,
}

impl Rights {
  #[must_use]
  pub fn may_publish(&self, topic: &str) -> bool {
    covers(self.publish.as_deref(), topic)
  }

  fn may_subscribe(&self, filter: &str) -> bool {
    covers(self.subscribe.as_deref(), filter)
  }
}

fn covers(filters: Option<&[Filter]>, wanted: &str) -> bool {
  filters.is_none_or(|all| all.iter().any(|filter| filter.covers(wanted)))
}

pub struct Guard {
  version: Version,
  rights: Rights,
  /// Whether the topic that an alias stands for is allowed.
  aliases: HashMap<u16, bool>,
  /// How many of them the broker wants.
  most_aliases: u32,
  /// Messages with QoS 2 that went nowhere, until the client has asked about them again.
  released: HashSet<u16>,
  /// For each question of a client with something refused in it: the codes of the whole answer.
  /// `None` is for the broker to say.
  subscriptions: HashMap<u16, Vec<Option<u8>>>,
}

/// What becomes of a message.
#[derive(Debug, Eq, PartialEq)]
pub enum Fate {
  Pass,
  /// The client may get an answer, so that it doesn't send it again.
  Drop(Option<Bytes>),
}

/// What becomes of a question for topics.
#[derive(Debug, Eq, PartialEq)]
pub enum Asked {
  Pass,
  /// The broker gets this instead.
  Changed(Bytes),
  /// The broker hears nothing, and this is the answer.
  Answered(Bytes),
}

/// What the broker said in its yes.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Welcome {
  pub is_yes: bool,
  /// In seconds, instead of what the client said.
  pub keep_alive: Option<u16>,
  /// The same yes with our own limit in it.
  pub changed: Option<Bytes>,
}

impl Guard {
  pub fn new(version: Version, rights: Rights) -> Self {
    Self {
      version,
      rights,
      aliases: HashMap::new(),
      most_aliases: u32::from(u16::MAX),
      released: HashSet::new(),
      subscriptions: HashMap::new(),
    }
  }

  /// A message of the client.
  pub fn publish(&mut self, message: &Publish<'_>) -> Result<Fate, Bad> {
    let allowed = match message.alias {
      Some(alias) => {
        if u32::from(alias) > self.most_aliases {
          return Err(Bad {
            code: 0x94,
            why: "an alias that the broker doesn't want",
          });
        }
        if message.topic.is_empty() {
          let known = self.aliases.get(&alias).copied();
          known.ok_or(Bad::protocol("an alias that stands for nothing"))?
        } else {
          let allowed = self.rights.may_publish(message.topic);
          self.aliases.insert(alias, allowed);
          allowed
        }
      }
      None => self.rights.may_publish(message.topic),
    };
    if allowed {
      return Ok(Fate::Pass);
    }
    let is_old = self.version == Version::V3;
    let answer = |kind| answer_to(self.version, kind, message.id, NOT_ALLOWED);
    Ok(Fate::Drop(match message.qos {
      0 => None,
      1 => Some(answer(PUBACK)),
      _ => {
        // In MQTT 5.0 a no ends the exchange. Before, there is no way to say no.
        if is_old {
          if self.released.len() >= MOST_WAITING {
            return Err(Bad::NOT_ALLOWED);
          }
          self.released.insert(message.id);
        }
        Some(answer(PUBREC))
      }
    }))
  }

  /// The answer to a `PUBREL`, if it is about a message that went nowhere.
  pub fn release(&mut self, body: &[u8]) -> Option<Bytes> {
    let id = Reader(body).short().ok()?;
    let is_ours = self.released.remove(&id);
    is_ours.then(|| answer_to(self.version, PUBCOMP, id, 0))
  }

  /// A question for topics (section 3.8). `refused` hears about each one that isn't allowed.
  pub fn subscribe(&mut self, body: &[u8], mut refused: impl FnMut()) -> Result<Asked, Bad> {
    let mut reader = Reader(body);
    let id = reader.short()?;
    if id == 0 {
      return Err(Bad::protocol("a question has the number 0"));
    }
    if self.version == Version::V5 {
      Properties::read(&mut reader, OF_SUBSCRIBE)?;
    }
    let mut kept = BytesMut::new();
    kept.put_slice(body.get(..body.len() - reader.0.len()).unwrap_or_default());
    if reader.is_empty() {
      return Err(Bad::protocol("a question for no topic"));
    }
    let mut codes = Vec::new();
    while !reader.is_empty() {
      let text = reader.text()?;
      let options = reader.byte()?;
      let filter = Filter::read_subscription(text).ok_or(Bad {
        code: 0x8f,
        why: "a filter that isn't one",
      })?;
      let most = if self.version == Version::V3 { 2 } else { 0x2e };
      if options > most || options & 3 == 3 {
        return Err(Bad::malformed("a filter has wrong options"));
      }
      if self.rights.may_subscribe(filter.text()) {
        put_binary(&mut kept, text.as_bytes());
        kept.put_u8(options);
        codes.push(None);
      } else {
        refused();
        codes.push(Some(match self.version {
          Version::V3 => 0x80,
          Version::V5 => NOT_ALLOWED,
        }));
      }
    }
    if codes.iter().all(Option::is_none) {
      // The number may be one that was used before.
      self.subscriptions.remove(&id);
      return Ok(Asked::Pass);
    }
    if codes.iter().all(Option::is_some) {
      let codes: Vec<u8> = codes.into_iter().flatten().collect();
      return Ok(Asked::Answered(self.suback(id, &[0], &codes)));
    }
    if self.subscriptions.len() >= MOST_WAITING {
      return Err(Bad::protocol("too many questions without an answer"));
    }
    self.subscriptions.insert(id, codes);
    Ok(Asked::Changed(packet(0x82, &kept).freeze()))
  }

  fn suback(&self, id: u16, properties: &[u8], codes: &[u8]) -> Bytes {
    let mut body = BytesMut::new();
    body.put_u16(id);
    if self.version == Version::V5 {
      body.put_slice(properties);
    }
    body.put_slice(codes);
    packet(0x90, &body).freeze()
  }

  /// The answer of the broker to such a question, with what it didn't hear about. `None`: it is
  /// fine as it is.
  pub fn answer_to_subscribe(&mut self, body: &[u8]) -> Result<Option<Bytes>, Bad> {
    let mut reader = Reader(body);
    let id = reader.short()?;
    let Some(codes) = self.subscriptions.remove(&id) else {
      return Ok(None);
    };
    let before = reader.0;
    if self.version == Version::V5 {
      let length = reader.length()?;
      reader.take(length)?;
    }
    let properties = before
      .get(..before.len() - reader.0.len())
      .unwrap_or_default();
    let mut said = reader.0.iter();
    let codes = codes
      .into_iter()
      .map(|code| code.or_else(|| said.next().copied()));
    let codes: Option<Vec<u8>> = codes.collect();
    let codes = codes.filter(|_| said.next().is_none());
    let codes = codes.ok_or(Bad::protocol("the broker answers another question"))?;
    Ok(Some(self.suback(id, properties, &codes)))
  }

  /// The first answer of the broker (section 3.2). `largest` is our limit for a packet.
  pub fn welcome(&mut self, body: &[u8], largest: u32) -> Result<Welcome, Bad> {
    let mut reader = Reader(body);
    let start = reader.take(2)?;
    let is_yes = start.last() == Some(&0);
    if self.version == Version::V3 {
      return Ok(Welcome {
        is_yes,
        ..Welcome::default()
      });
    }
    let properties = Properties::read(&mut reader, OF_CONNACK)?;
    // Without a word about it, the broker wants none.
    self.most_aliases = properties.number(TOPIC_ALIAS_MAXIMUM).unwrap_or(0);
    let keep_alive = properties.number(SERVER_KEEP_ALIVE);
    let theirs = properties.number(MAXIMUM_PACKET_SIZE);
    let changed = theirs.is_none_or(|theirs| theirs > largest).then(|| {
      let changed = properties.with(MAXIMUM_PACKET_SIZE, largest);
      let mut body = BytesMut::from(start);
      Properties::known(&changed).write(&mut body);
      packet(0x20, &body).freeze()
    });
    Ok(Welcome {
      is_yes,
      keep_alive: keep_alive.and_then(|seconds| u16::try_from(seconds).ok()),
      changed: changed.filter(|_| is_yes),
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn filters(all: &[&str]) -> Option<Arc<[Filter]>> {
    let filters = all.iter().map(|one| Filter::read(one).expect("a filter"));
    Some(filters.collect())
  }

  fn guard(version: Version) -> Guard {
    let rights = Rights {
      publish: filters(&["mine/#"]),
      subscribe: filters(&["mine/#", "news/+"]),
    };
    Guard::new(version, rights)
  }

  fn message(topic: &str, qos: u8, alias: Option<u16>) -> Publish<'_> {
    Publish {
      topic,
      alias,
      qos,
      id: u16::from(qos > 0) * 7,
    }
  }

  fn dropped(answer: &'static [u8]) -> Result<Fate, Bad> {
    Ok(Fate::Drop(Some(Bytes::from_static(answer))))
  }

  #[test]
  fn a_message_on_a_foreign_topic_goes_nowhere() {
    let mut old = guard(Version::V3);
    assert_eq!(old.publish(&message("mine/a", 1, None)), Ok(Fate::Pass));
    assert_eq!(old.publish(&message("a", 0, None)), Ok(Fate::Drop(None)));
    let yes = dropped(&[0x40, 2, 0, 7]);
    assert_eq!(old.publish(&message("a", 1, None)), yes);
    let mut new = guard(Version::V5);
    let no = dropped(&[0x40, 3, 0, 7, 0x87]);
    assert_eq!(new.publish(&message("a", 1, None)), no);
  }

  #[test]
  fn the_exchange_of_a_refused_message_with_qos_2_comes_to_its_end() {
    let mut old = guard(Version::V3);
    let received = dropped(&[0x50, 2, 0, 7]);
    assert_eq!(old.publish(&message("a", 2, None)), received);
    let complete = Bytes::from_static(&[0x70, 2, 0, 7]);
    assert_eq!(old.release(&[0, 7]), Some(complete));
    assert_eq!(old.release(&[0, 7]), None);
    let mut new = guard(Version::V5);
    let no = dropped(&[0x50, 3, 0, 7, 0x87]);
    assert_eq!(new.publish(&message("a", 2, None)), no);
    assert_eq!(new.release(&[0, 7]), None);
  }

  #[test]
  fn an_alias_has_the_rights_of_its_topic() {
    let mut new = guard(Version::V5);
    let named = |topic, alias| message(topic, 0, Some(alias));
    assert!(new.publish(&named("", 1)).is_err());
    assert_eq!(new.publish(&named("mine/a", 1)), Ok(Fate::Pass));
    assert_eq!(new.publish(&named("a", 2)), Ok(Fate::Drop(None)));
    assert_eq!(new.publish(&named("", 1)), Ok(Fate::Pass));
    assert_eq!(new.publish(&named("", 2)), Ok(Fate::Drop(None)));
    assert_eq!(new.publish(&named("mine/a", 2)), Ok(Fate::Pass));
    assert_eq!(new.publish(&named("", 2)), Ok(Fate::Pass));
  }

  #[test]
  fn an_alias_that_the_broker_does_not_want_is_a_mistake() {
    let mut new = guard(Version::V5);
    let welcome = new.welcome(&[0, 0, 3, 0x22, 0, 1], 9);
    assert!(welcome.is_ok_and(|welcome| welcome.is_yes));
    let named = |alias| message("mine/a", 0, Some(alias));
    assert_eq!(new.publish(&named(1)), Ok(Fate::Pass));
    assert!(new.publish(&named(2)).is_err());
  }

  #[test]
  fn the_broker_hears_only_of_filters_that_are_allowed() {
    let mut old = guard(Version::V3);
    let mut refused = 0;
    let asked = old.subscribe(b"\0\x07\0\x01#\x01\0\x06news/a\x01\0\x01b\0", || {
      refused += 1
    });
    assert_eq!(refused, 2);
    let kept = Bytes::from_static(b"\x82\x0b\0\x07\0\x06news/a\x01");
    assert_eq!(asked, Ok(Asked::Changed(kept)));
    let answer = old.answer_to_subscribe(&[0, 7, 1]);
    let whole = Bytes::from_static(&[0x90, 5, 0, 7, 0x80, 1, 0x80]);
    assert_eq!(answer, Ok(Some(whole)));
    assert_eq!(old.answer_to_subscribe(&[0, 7, 1]), Ok(None));
  }

  #[test]
  fn a_question_without_anything_allowed_is_answered_here() {
    let mut new = guard(Version::V5);
    let asked = new.subscribe(b"\0\x07\0\0\x01#\0", || {});
    let answer = Bytes::from_static(&[0x90, 4, 0, 7, 0, 0x87]);
    assert_eq!(asked, Ok(Asked::Answered(answer)));
    let asked = new.subscribe(b"\0\x07\0\0\x06mine/#\0", || {});
    assert_eq!(asked, Ok(Asked::Pass));
  }

  #[test]
  fn a_shared_subscription_needs_the_right_for_what_it_shares() {
    let mut new = guard(Version::V5);
    let mut ask = |filter: &str| {
      let mut body = BytesMut::from(&[0, 7, 0][..]);
      put_binary(&mut body, filter.as_bytes());
      body.put_u8(0);
      new.subscribe(&body, || {})
    };
    assert_eq!(ask("$share/g/mine/a"), Ok(Asked::Pass));
    assert!(matches!(ask("$share/g/a"), Ok(Asked::Answered(_))));
    assert!(ask("$share/g").is_err());
  }

  #[test]
  fn refuses_questions_that_are_cut_or_malformed() {
    let whole = b"\0\x07\0\x06news/a\x01";
    for end in 0..whole.len() {
      let cut = whole.get(..end).expect("it is shorter");
      let asked = guard(Version::V3).subscribe(cut, || {});
      assert!(asked.is_err(), "{end}");
    }
    for bad in [
      &b"\0\0\0\x01a\0"[..],
      b"\0\x07\0\x01a\x03",
      b"\0\x07\0\x02a#\0",
    ] {
      assert!(guard(Version::V3).subscribe(bad, || {}).is_err());
    }
  }

  #[test]
  fn an_answer_with_too_many_or_too_few_codes_is_a_mistake() {
    for codes in [&[0, 7][..], &[0, 7, 0, 0]] {
      let mut old = guard(Version::V3);
      let asked = old.subscribe(b"\0\x07\0\x01#\0\0\x06news/a\0", || {});
      assert!(matches!(asked, Ok(Asked::Changed(_))));
      assert!(old.answer_to_subscribe(codes).is_err());
    }
  }

  #[test]
  fn the_client_hears_the_smaller_limit() {
    let mut new = guard(Version::V5);
    let ours = Bytes::from_static(&[0x20, 8, 0, 0, 5, 0x27, 0, 0, 1, 0]);
    let changed = |welcome: Result<Welcome, Bad>| welcome.map(|welcome| welcome.changed);
    assert_eq!(changed(new.welcome(&[0, 0, 0], 256)), Ok(Some(ours)));
    let small = [0, 0, 5, 0x27, 0, 0, 0, 9];
    assert_eq!(changed(new.welcome(&small, 256)), Ok(None));
    assert_eq!(changed(new.welcome(&[0, 0x87, 0], 256)), Ok(None));
    let keep = new.welcome(&[0, 0, 3, 0x13, 0, 9], 256);
    assert_eq!(keep.map(|welcome| welcome.keep_alive), Ok(Some(9)));
  }
}
