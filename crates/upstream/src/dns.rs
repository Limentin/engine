//! As much of DNS (RFC 1035) as a health check needs.

use limentin_config::Protocol;

const HEAD: usize = 12;
const TYPE_A: u8 = 1;
const TYPE_NS: u8 = 2;

/// Asks for the address of a name, or for the servers of the root.
pub fn question(id: u16, name: &str, protocol: Protocol) -> Vec<u8> {
  let [high, low] = id.to_be_bytes();
  // Please look further if you have to, and there is one question.
  let mut message = vec![high, low, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
  let name = name.trim_end_matches('.');
  for label in name.split('.').filter(|label| !label.is_empty()) {
    // The config refuses labels that are longer.
    message.push(u8::try_from(label.len()).unwrap_or_default());
    message.extend(label.as_bytes());
  }
  let kind = if name.is_empty() { TYPE_NS } else { TYPE_A };
  message.extend([0, 0, kind, 0, 1]);
  if protocol == Protocol::Tcp {
    let length = u16::try_from(message.len()).unwrap_or_default();
    message.splice(0..0, length.to_be_bytes());
  }
  message
}

/// How the server answered, 0 when all is well. `None` when it isn't the answer to our question.
pub fn status(id: u16, answer: &[u8], protocol: Protocol) -> Option<u8> {
  let answer = match protocol {
    Protocol::Udp => answer,
    Protocol::Tcp => {
      let (length, rest) = answer.split_first_chunk::<2>()?;
      rest.get(..usize::from(u16::from_be_bytes(*length)))?
    }
  };
  let [high, low, flags, status, ..] = *answer.first_chunk::<HEAD>()?;
  let is_answer = flags & 0x80 != 0 && u16::from_be_bytes([high, low]) == id;
  is_answer.then_some(status & 0x0f)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn asks_for_a_name_and_for_the_root() {
    let question = |name| question(0x1234, name, Protocol::Udp);
    let head = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let name = question("a.com.");
    assert_eq!(name[..HEAD], head);
    assert_eq!(&name[HEAD..], b"\x01a\x03com\0\0\x01\0\x01");
    assert_eq!(&question(".")[HEAD..], b"\0\0\x02\0\x01");
  }

  #[test]
  fn tcp_has_the_length_in_front() {
    let question = question(1, "a", Protocol::Tcp);
    assert_eq!(question[..2], [0, 19]);
    assert_eq!(question.len(), 21);
  }

  #[test]
  fn reads_only_whole_answers_to_the_own_question() {
    let good = [0, 7, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    assert_eq!(status(7, &good, Protocol::Udp), Some(0));
    let mut broken = good;
    broken[3] = 0x82;
    assert_eq!(status(7, &broken, Protocol::Udp), Some(2));
    assert_eq!(status(8, &good, Protocol::Udp), None);
    assert_eq!(status(7, &good[..11], Protocol::Udp), None);
    let mut question = good;
    question[2] = 1;
    assert_eq!(status(7, &question, Protocol::Udp), None);
    let framed = [&[0, 12][..], &good].concat();
    assert_eq!(status(7, &framed, Protocol::Tcp), Some(0));
    assert_eq!(status(7, &framed[..13], Protocol::Tcp), None);
    assert_eq!(status(7, &[0], Protocol::Tcp), None);
  }
}
