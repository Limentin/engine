//! The messages with which clients and media servers agree on a call.

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};

use crate::sdp::{
  Candidate, Description, hide_candidates, own_candidate, read_candidate, show_only,
};

/// What a server gets instead of an address of its client: one that nobody can use (RFC 5737).
/// Leaving it out would break the messages of some programs.
const NOWHERE: &str = "candidate:0 1 tcp 1 192.0.2.1 9 typ host tcptype active";
/// Messages inside of messages.
const DEEPEST: usize = 2;

/// Where the packets of a call have to go.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
  /// The addresses of the gateway, as clients see them.
  pub ours: &'a [SocketAddr],
  /// The server that the message is from.
  pub server: IpAddr,
}

/// A message of a server, and what it said.
#[derive(Debug, Default)]
pub struct Changed {
  /// With the addresses of the gateway instead of its own.
  pub text: String,
  pub descriptions: Vec<Description>,
  /// Addresses that came on their own, with the name of the end that they belong to.
  pub addresses: Vec<(SocketAddr, Option<String>)>,
}

/// How a media server and its clients write their messages. Servers with messages of their own get
/// one more of these.
pub trait Messages: Send + Sync {
  /// A message of the server. `None`: it says nothing about packets, and goes through as it is.
  fn to_client(&self, text: &str, place: Place<'_>) -> Option<Changed>;

  /// A message of the client, without any of its addresses. `None` as above.
  fn to_server(&self, text: &str) -> Option<String>;
}

/// The one for this content type.
#[must_use]
pub fn messages(content_type: &str) -> Option<&'static dyn Messages> {
  let kind = content_type.split(';').next().unwrap_or_default().trim();
  let kind = kind.to_ascii_lowercase();
  match kind.as_str() {
    "application/sdp" | "application/trickle-ice-sdpfrag" => Some(&Sdp),
    kind if kind == "application/json" || kind.ends_with("+json") => Some(&Json),
    _ => None,
  }
}

/// Nothing but a description or a part of one, as WHIP (RFC 9725) and WHEP have it.
pub struct Sdp;

impl Messages for Sdp {
  fn to_client(&self, text: &str, place: Place<'_>) -> Option<Changed> {
    Some(Changed {
      text: show_only(text, place.ours),
      descriptions: vec![Description::read(text, Some(place.server))],
      addresses: Vec::new(),
    })
  }

  fn to_server(&self, text: &str) -> Option<String> {
    Some(hide_candidates(text))
  }
}

/// JSON, or anything else with JSON in it, with descriptions and addresses as strings somewhere.
/// Everything around them stays as it is.
pub struct Json;

impl Messages for Json {
  fn to_client(&self, text: &str, place: Place<'_>) -> Option<Changed> {
    let mut changed = Changed::default();
    let new = change_strings(text, DEEPEST, &mut |value| {
      if is_description(value) {
        let server = Some(place.server);
        changed.descriptions.push(Description::read(value, server));
        return Some(show_only(value, place.ours));
      }
      let (start, candidate) = split_candidate(value)?;
      if let Some(Candidate { address, name, .. }) = read_candidate(candidate) {
        changed.addresses.push((address, name));
      }
      Some(format!("{start}{}", own_candidate(place.ours)?))
    })?;
    changed.text = new;
    Some(changed)
  }

  fn to_server(&self, text: &str) -> Option<String> {
    change_strings(text, DEEPEST, &mut |value| {
      if is_description(value) {
        return Some(hide_candidates(value));
      }
      let (start, _) = split_candidate(value)?;
      Some(format!("{start}{NOWHERE}"))
    })
  }
}

fn is_description(value: &str) -> bool {
  value.starts_with("v=0\r\n") || value.starts_with("v=0\n")
}

/// With what is before the `candidate:`.
fn split_candidate(value: &str) -> Option<(&str, &str)> {
  let rest = value.strip_prefix("a=").unwrap_or(value);
  let start = value.get(..value.len() - rest.len())?;
  rest.starts_with("candidate:").then_some((start, rest))
}

/// Changes the values of strings, or `None` if all of them stay.
fn change_strings(
  text: &str,
  depth: usize,
  change: &mut impl FnMut(&str) -> Option<String>,
) -> Option<String> {
  // Any letter can also be written as a number, such as `\u0063` for a `c`.
  let may_be_there = ["candidate:", "v=0", "\\u"];
  if !may_be_there.iter().any(|sign| text.contains(sign)) {
    return None;
  }
  let mut new = String::with_capacity(text.len());
  let mut has_changed = false;
  let mut rest = text;
  while let Some(start) = rest.find('"') {
    let (before, string) = rest.split_at_checked(start)?;
    new.push_str(before);
    let Some(length) = length_of_string(string) else {
      rest = string;
      break;
    };
    let (string, after) = string.split_at_checked(length)?;
    rest = after;
    let changed = serde_json::from_str::<Cow<'_, str>>(string)
      .ok()
      .and_then(|value| {
        change(&value).or_else(|| {
          let depth = depth.checked_sub(1)?;
          value
            .contains('"')
            .then(|| change_strings(&value, depth, change))?
        })
      });
    match changed {
      Some(changed) => {
        has_changed = true;
        new.push_str(&serde_json::Value::String(changed).to_string());
      }
      None => new.push_str(string),
    }
  }
  new.push_str(rest);
  has_changed.then_some(new)
}

/// Of a string that starts with a quote, up to the one that ends it.
fn length_of_string(text: &str) -> Option<usize> {
  let mut is_escaped = false;
  for (place, byte) in text.bytes().enumerate().skip(1) {
    match byte {
      _ if is_escaped => is_escaped = false,
      b'\\' => is_escaped = true,
      b'"' => return Some(place + 1),
      _ => {}
    }
  }
  None
}

#[cfg(test)]
mod tests {
  use super::*;

  const OURS: &str = "203.0.113.7:443";
  const SDP: &str = r"v=0\r\no=- 7 1 IN IP4 0.0.0.0\r\nm=audio 9 X 0\r\na=ice-ufrag:u\r\na=ice-pwd:p\r\na=candidate:1 1 udp 9 10.0.0.7 40001 typ host\r\n";

  fn from_server(messages: &dyn Messages, text: &str) -> Option<Changed> {
    let ours = [OURS.parse().expect("an address")];
    let server = IpAddr::from([10, 0, 0, 7]);
    messages.to_client(
      text,
      Place {
        ours: &ours,
        server,
      },
    )
  }

  #[test]
  fn finds_a_description_wherever_it_is_in_json() {
    let plain = format!(r#"{{"b":1,"jsep":{{"type":"answer","sdp":"{SDP}"}},"a":[0.10]}}"#);
    let quoted = serde_json::to_string(&plain).expect("a string");
    for text in [
      plain.clone(),
      format!(r#"42["message",{plain}]"#),
      format!(r#"{{"data":{quoted}}}"#),
    ] {
      let changed = from_server(&Json, &text).expect("a description");
      assert!(!changed.text.contains("10.0.0.7"), "{}", changed.text);
      assert!(changed.text.contains("203.0.113.7 443 typ host"));
      let leg = &changed.descriptions[0].legs[0];
      assert_eq!((&*leg.name, &*leg.password), ("u", "p"));
      assert_eq!(leg.server, "10.0.0.7:40001".parse().ok());
      let hidden = Json.to_server(&text).expect("a description");
      assert!(!hidden.contains("candidate:"), "{hidden}");
      assert!(hidden.contains("a=ice-ufrag:u"));
    }
    let changed = from_server(&Json, &plain).expect("a description");
    assert!(
      changed.text.starts_with(r#"{"b":1,"jsep""#),
      "the rest stays"
    );
    assert!(changed.text.ends_with(r#""a":[0.10]}"#));
  }

  #[test]
  fn addresses_on_their_own_change_too() {
    let text = r#"{"candidate":"candidate:1 1 UDP 5 10.0.0.7 40001 typ host ufrag u"}"#;
    let changed = from_server(&Json, text).expect("an address");
    let address = "10.0.0.7:40001".parse().expect("an address");
    assert_eq!(changed.addresses, [(address, Some("u".to_owned()))]);
    assert!(changed.text.contains("203.0.113.7 443"), "{}", changed.text);
    let hidden = Json.to_server(text).expect("an address");
    assert_eq!(hidden, format!(r#"{{"candidate":"{NOWHERE}"}}"#));
  }

  #[test]
  fn nobody_hides_an_address_behind_other_letters() {
    for text in [
      r#"{"candidate":"\u0063andidate:1 1 udp 5 10.0.0.7 40001 typ host"}"#,
      r#"{"sdp":"\u0076=0\r\na=\u0063andidate:1 1 udp 5 10.0.0.7 40001 typ host\r\n"}"#,
      r#"{"sdp":"v=0\r\ns=-\ra=candidate:1 1 udp 5 10.0.0.7 40001 typ host\r\n"}"#,
      r#"{"sdp":"v=0\r\no=- 1 1 IN IP4 10.0.0.7\r\n"}"#,
    ] {
      let hidden = Json.to_server(text).unwrap_or_else(|| text.to_owned());
      assert!(!hidden.contains("10.0.0.7"), "{hidden}");
    }
  }

  #[test]
  fn everything_else_goes_through() {
    for text in [
      "",
      r#"{"chat":"my candidate: v=0"}"#,
      r#"{"cut":"v=0\r\n"#,
      r#"{"bad":"v=0\q"}"#,
      r#"{"candidate":""}"#,
    ] {
      assert!(from_server(&Json, text).is_none(), "{text}");
      assert!(Json.to_server(text).is_none(), "{text}");
    }
  }

  #[test]
  fn the_content_type_says_which_messages_come() {
    let is_known = |kind| messages(kind).is_some();
    assert!(is_known("application/sdp"));
    assert!(is_known("application/trickle-ice-sdpfrag"));
    assert!(is_known("Application/JSON; charset=utf-8"));
    assert!(!is_known("text/html"));
  }
}
