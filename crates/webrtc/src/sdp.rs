//! Descriptions of calls (SDP, RFC 8866, with the lines for ICE of RFC 8839).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use crate::calls::Leg;

/// The preference of a direct address, as RFC 8445 recommends it. Each next address of the gateway
/// is a little less welcome.
const FIRST_PRIORITY: u32 = (126 << 24) | (65_535 << 8) | 255;
const STEP: u32 = 1 << 8;

/// What a description says that matters for its packets.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Description {
  /// Who checks its connections with which name and password, once for each name.
  pub legs: Vec<Leg>,
  /// The clock of each kind of media, in ticks for a second.
  pub clocks: HashMap<u8, u32>,
  /// Stays the same when a sender describes a call again.
  pub origin: Option<String>,
}

/// The lines of an SDP or of a part of one, whatever they end with.
fn lines(text: &str) -> impl Iterator<Item = &str> {
  // Some programs take one of the two letters for the end of a line, too.
  text.split(['\r', '\n']).filter(|line| !line.is_empty())
}

impl Description {
  /// `server` is where its sender can be reached best, if that is known.
  #[must_use]
  pub fn read(text: &str, server: Option<IpAddr>) -> Self {
    let mut all = Self::default();
    // Those of the whole call count where a part has none.
    let (mut general, mut own) = ((None, None), (None, None));
    let mut candidates = Vec::new();
    let mut in_part = false;
    for line in lines(text).chain(["m="]) {
      if line.starts_with("m=") {
        if in_part || line == "m=" {
          let (name, password): (Option<&str>, Option<&str>) = own;
          let name = name.or(general.0);
          let password = password.or(general.1);
          all.add(name.zip(password), &candidates, server);
        } else {
          general = own;
        }
        // What was found before the first part is for all of them.
        candidates.clear();
        own = (None, None);
        in_part = true;
      } else if let Some(origin) = line.strip_prefix("o=") {
        all.origin = origin.split(' ').nth(1).map(str::to_owned);
      } else if let Some(name) = line.strip_prefix("a=ice-ufrag:") {
        own.0 = Some(name.trim());
      } else if let Some(password) = line.strip_prefix("a=ice-pwd:") {
        own.1 = Some(password.trim());
      } else if let Some(candidate) = line.strip_prefix("a=") {
        candidates.extend(read_candidate(candidate));
        all.clocks.extend(read_clock(candidate));
      }
    }
    all
  }

  fn add(
    &mut self,
    secret: Option<(&str, &str)>,
    candidates: &[Candidate],
    wanted: Option<IpAddr>,
  ) {
    let Some((name, password)) = secret else {
      return;
    };
    let best = |one: &&Candidate| (Some(one.address.ip()) == wanted, one.priority);
    let server = candidates.iter().max_by_key(best);
    let server = server.map(|one| one.address);
    if let Some(known) = self.legs.iter_mut().find(|leg| leg.name == name) {
      known.server = known.server.or(server);
      return;
    }
    self.legs.push(Leg {
      name: name.to_owned(),
      password: password.to_owned(),
      server,
    });
  }
}

/// An address where somebody can be reached over UDP.
pub struct Candidate {
  pub address: SocketAddr,
  priority: u32,
  /// The name of the end that it belongs to.
  pub name: Option<String>,
}

/// `candidate:1 1 udp 2130706431 192.0.2.1 54321 typ host`
pub fn read_candidate(text: &str) -> Option<Candidate> {
  let mut words = text.strip_prefix("candidate:")?.split_ascii_whitespace();
  let mut next = || words.next();
  let (_, part, protocol) = (next()?, next()?, next()?);
  let priority = next()?.parse().ok()?;
  let address: IpAddr = next()?.parse().ok()?;
  let port = next()?.parse().ok()?;
  let is_usable = part == "1" && protocol.eq_ignore_ascii_case("udp") && port != 0;
  let mut rest = words.skip_while(|word| *word != "ufrag");
  is_usable.then(|| Candidate {
    address: SocketAddr::new(address, port),
    priority,
    name: rest.nth(1).map(str::to_owned),
  })
}

/// `rtpmap:111 opus/48000/2`
fn read_clock(text: &str) -> Option<(u8, u32)> {
  let (kind, name) = text.strip_prefix("rtpmap:")?.split_once(' ')?;
  let mut parts = name.split('/');
  // What is sent again comes whenever it is needed, so its times say nothing.
  let codec = parts
    .next()
    .filter(|codec| !codec.eq_ignore_ascii_case("rtx"))?;
  let clock = parts.next().filter(|_| !codec.is_empty())?;
  let clock: u32 = clock.trim().parse().ok()?;
  Some((kind.parse().ok()?, clock)).filter(|(_, clock)| *clock > 0)
}

/// Says that the only address is ours, as `candidate:0 …`.
pub fn own_candidate(addresses: &[SocketAddr]) -> Option<String> {
  let first = own_candidates(addresses).next()?;
  first.strip_prefix("a=").map(str::to_owned)
}

fn own_candidates(addresses: &[SocketAddr]) -> impl Iterator<Item = String> {
  addresses.iter().zip(0_u32..).map(|(address, number)| {
    let (ip, port) = (address.ip(), address.port());
    let priority = FIRST_PRIORITY.saturating_sub(number * STEP);
    format!("a=candidate:{number} 1 udp {priority} {ip} {port} typ host")
  })
}

/// The description of a server as its client gets it: the only addresses in it are ours.
#[must_use]
pub fn show_only(text: &str, addresses: &[SocketAddr]) -> String {
  rewrite(text, addresses, true)
}

/// The description of a client as its server gets it: without any address, so that nothing goes
/// past the gateway and the server doesn't see where the client is.
#[must_use]
pub fn hide_candidates(text: &str) -> String {
  rewrite(text, &[], false)
}

fn rewrite(text: &str, addresses: &[SocketAddr], is_complete: bool) -> String {
  let mut new = String::with_capacity(text.len() + 200);
  let mut add = |line: &str| {
    new.push_str(line);
    new.push_str("\r\n");
  };
  // Whether the lines with our addresses are still missing in this part.
  let mut missing = false;
  let mut rest = lines(text).peekable();
  while let Some(line) = rest.next() {
    let is_part = line.starts_with("m=");
    if is_part {
      // A part with port 0 was refused.
      missing = is_complete && line.split_ascii_whitespace().nth(1) != Some("0");
      add(&without_port(line, addresses.first()));
    } else if line.starts_with("c=") {
      add(&format!("c={}", network(addresses.first())));
    } else if let Some(origin) = line.strip_prefix("o=") {
      // A name and two numbers, and then the address of whoever wrote it.
      let mut words: Vec<&str> = origin.split(' ').take(3).collect();
      let network = network(addresses.first());
      words.push(&network);
      add(&format!("o={}", words.join(" ")));
    } else if [
      "a=candidate:",
      "a=end-of-candidates",
      "a=rtcp:",
      "a=remote-candidates:",
    ]
    .iter()
    .all(|start| !line.starts_with(start))
    {
      add(line);
    }
    let ends_part = rest.peek().is_none_or(|next| next.starts_with("m="));
    if missing && ends_part {
      own_candidates(addresses).for_each(|line| add(&line));
      add("a=end-of-candidates");
      missing = false;
    }
  }
  new
}

/// 9 is the port that stands for "look at the candidates".
fn without_port(line: &str, address: Option<&SocketAddr>) -> String {
  let mut words: Vec<&str> = line.split(' ').collect();
  let port = address.map_or(9, SocketAddr::port).to_string();
  if let Some(place) = words.get_mut(1).filter(|port| **port != "0") {
    *place = &port;
  }
  words.join(" ")
}

fn network(address: Option<&SocketAddr>) -> String {
  match address.map(SocketAddr::ip) {
    None => "IN IP4 0.0.0.0".to_owned(),
    Some(IpAddr::V4(ip)) => format!("IN IP4 {ip}"),
    Some(IpAddr::V6(ip)) => format!("IN IP6 {ip}"),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const ANSWER: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0 1\r\n\
    m=audio 40001 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 10.0.0.7\r\na=mid:0\r\n\
    a=ice-ufrag:srv1\r\na=ice-pwd:secret-secret-secret-1\r\na=rtpmap:111 opus/48000/2\r\n\
    a=candidate:1 1 udp 2130706431 172.17.0.2 40001 typ host\r\n\
    a=candidate:2 1 udp 2130706430 10.0.0.7 40002 typ host\r\n\
    a=candidate:3 1 tcp 2130706432 10.0.0.7 9 typ host tcptype active\r\n\
    a=candidate:4 2 udp 2130706433 10.0.0.7 40003 typ host\r\na=end-of-candidates\r\n\
    m=video 40001 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 10.0.0.7\r\na=mid:1\r\n\
    a=ice-ufrag:srv1\r\na=ice-pwd:secret-secret-secret-1\r\na=rtpmap:96 VP8/90000\r\na=rtpmap:97 rtx/90000\r\n\
    m=video 0 UDP/TLS/RTP/SAVPF 97\r\nc=IN IP4 0.0.0.0\r\na=inactive\r\n";

  fn address(text: &str) -> SocketAddr {
    text.parse().expect("an address")
  }

  #[test]
  fn finds_the_name_the_password_and_the_best_address() {
    let known = Description::read(ANSWER, address("10.0.0.7:1").ip().into());
    let leg = Leg {
      name: "srv1".to_owned(),
      password: "secret-secret-secret-1".to_owned(),
      server: Some(address("10.0.0.7:40002")),
    };
    assert_eq!(known.legs, [leg]);
    assert_eq!(known.clocks, HashMap::from([(111, 48_000), (96, 90_000)]));
    assert_eq!(known.origin.as_deref(), Some("1"));
    let unknown = Description::read(ANSWER, None);
    assert_eq!(unknown.legs[0].server, Some(address("172.17.0.2:40001")));
  }

  #[test]
  fn a_name_for_the_whole_call_counts_for_its_parts() {
    let text = "v=0\na=ice-ufrag:all\na=ice-pwd:one\nm=audio 9 X 0\nm=video 9 X 1\n\
                a=ice-ufrag:own\na=ice-pwd:two\na=candidate:1 1 UDP 1 ::1 5 typ host\n";
    let known = Description::read(text, None);
    let names: Vec<_> = known
      .legs
      .iter()
      .map(|leg| (&*leg.name, leg.server))
      .collect();
    assert_eq!(names, [("all", None), ("own", Some(address("[::1]:5")))]);
  }

  #[test]
  fn a_client_only_sees_the_addresses_of_the_gateway() {
    let ours = [address("203.0.113.7:443"), address("[2001:db8::7]:443")];
    let text = show_only(ANSWER, &ours);
    for hidden in ["10.0.0.7", "172.17", "4000"] {
      assert!(!text.contains(hidden), "{hidden} is in {text}");
    }
    let first = "a=candidate:0 1 udp 2130706431 203.0.113.7 443 typ host\r\n";
    let second = "a=candidate:1 1 udp 2130706175 2001:db8::7 443 typ host\r\n";
    assert_eq!(text.matches(first).count(), 2, "{text}");
    assert_eq!(text.matches(second).count(), 2);
    assert_eq!(text.matches("a=end-of-candidates").count(), 2);
    assert!(text.contains("m=audio 443 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 203.0.113.7\r\n"));
    assert!(
      text.contains("m=video 0 UDP/TLS/RTP/SAVPF 97\r\n"),
      "still refused"
    );
    assert_eq!(Description::read(&text, None).legs[0].server, Some(ours[0]));
  }

  #[test]
  fn a_server_sees_no_address_of_the_client() {
    let text = hide_candidates(ANSWER);
    assert!(!text.contains("candidate"), "{text}");
    assert!(!text.contains("10.0.0.7"), "{text}");
    assert!(text.contains("m=audio 9 UDP"));
    assert!(text.contains("a=ice-pwd:secret-secret-secret-1\r\n"));
  }

  #[test]
  fn nonsense_is_no_call() {
    for text in [
      "",
      "m=",
      "a=ice-ufrag:x",
      "m=audio\na=candidate:\na=rtpmap:x y/z",
      "\u{0}\n\n",
    ] {
      assert_eq!(
        Description::read(text, None),
        Description::default(),
        "{text}"
      );
      let _ = show_only(text, &[]);
    }
  }
}
