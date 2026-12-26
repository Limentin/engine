use bytes::{Bytes, BytesMut};

/// One event of a stream, with everything that belongs to it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
  /// As it came, with the empty line at its end.
  pub raw: Bytes,
  pub name: String,
  pub data: String,
}

/// Cuts a stream of server-sent events into its events, however its pieces come in.
pub struct Events {
  rest: BytesMut,
  /// How much of `rest` was looked at, and where its current line begins.
  seen: usize,
  line: usize,
  most: usize,
}

impl Events {
  /// `most` is for one event, in bytes.
  #[must_use]
  pub fn new(most: usize) -> Self {
    Self {
      rest: BytesMut::new(),
      seen: 0,
      line: 0,
      most,
    }
  }

  pub fn add(&mut self, piece: &[u8]) {
    self.rest.extend_from_slice(piece);
  }

  /// Whether the event that isn't complete yet is longer than it may be.
  #[must_use]
  pub fn is_too_long(&self) -> bool {
    self.rest.len() > self.most
  }

  /// What came after the last whole event.
  pub fn take_rest(&mut self) -> Bytes {
    (self.seen, self.line) = (0, 0);
    self.rest.split().freeze()
  }
}

impl Iterator for Events {
  type Item = Event;

  fn next(&mut self) -> Option<Event> {
    while let Some(byte) = self.rest.get(self.seen) {
      let is_end = match byte {
        b'\n' => true,
        b'\r' => match self.rest.get(self.seen + 1) {
          // The line feed that may follow belongs to it.
          None => return None,
          Some(b'\n') => {
            self.seen += 1;
            true
          }
          Some(_) => true,
        },
        _ => false,
      };
      self.seen += 1;
      if !is_end {
        continue;
      }
      let is_empty = self
        .rest
        .get(self.line..self.seen)
        .is_some_and(|line| line.iter().all(|byte| matches!(byte, b'\r' | b'\n')));
      self.line = self.seen;
      if is_empty {
        let raw = self.rest.split_to(self.seen).freeze();
        (self.seen, self.line) = (0, 0);
        return Some(read(raw));
      }
    }
    None
  }
}

fn read(raw: Bytes) -> Event {
  let text = String::from_utf8_lossy(&raw);
  let (mut name, mut data) = (String::new(), None::<String>);
  for line in text.split(['\r', '\n']) {
    let (field, value) = line.split_once(':').unwrap_or((line, ""));
    let value = value.strip_prefix(' ').unwrap_or(value);
    match field {
      "event" => value.clone_into(&mut name),
      "data" => match &mut data {
        Some(data) => {
          data.push('\n');
          data.push_str(value);
        }
        None => data = Some(value.to_owned()),
      },
      _ => {}
    }
  }
  let data = data.unwrap_or_default();
  Event { raw, name, data }
}

#[cfg(test)]
mod tests {
  use super::*;

  const STREAM: &str =
    "event: a\ndata: {\"x\":1}\n\n: ping\r\n\r\ndata:one\r\ndata: two\r\n\r\ndata\r\rid: 5\n";

  #[test]
  fn events_are_the_same_wherever_the_stream_is_cut() {
    let mut whole = Events::new(1000);
    whole.add(STREAM.as_bytes());
    let events: Vec<Event> = whole.by_ref().collect();
    let read: Vec<_> = events
      .iter()
      .map(|event| (event.name.as_str(), event.data.as_str()))
      .collect();
    assert_eq!(
      read,
      [("a", "{\"x\":1}"), ("", ""), ("", "one\ntwo"), ("", "")]
    );
    let raw: Vec<u8> = events
      .iter()
      .flat_map(|event| event.raw.to_vec())
      .chain(whole.take_rest())
      .collect();
    assert_eq!(raw, STREAM.as_bytes());
    for cut in 0..=STREAM.len() {
      let (one, two) = STREAM.as_bytes().split_at(cut);
      let mut events_of = Events::new(1000);
      events_of.add(one);
      let mut found: Vec<Event> = events_of.by_ref().collect();
      events_of.add(two);
      found.extend(events_of.by_ref());
      assert_eq!(found, events, "{cut}");
    }
  }

  #[test]
  fn an_event_has_a_limit() {
    let mut events = Events::new(10);
    events.add(b"data: 12\n\n");
    assert!(events.next().is_some() && !events.is_too_long());
    events.add(b"data: 12345");
    assert!(events.next().is_none() && events.is_too_long());
  }
}
