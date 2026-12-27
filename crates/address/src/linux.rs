//! Adds and removes addresses with netlink (rtnetlink(7)), and tells the network where they are.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use limentin_config::SharedAddress;
use pnet_datalink::{Channel, Config, NetworkInterface, channel, interfaces};
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};
use rustix::net::{recv, sendto, socket_with};

const NEW_ADDRESS: u16 = 20;
const DELETE_ADDRESS: u16 = 21;
const ERROR: u16 = 2;
/// A request with an answer, and for a new address: change it if it is there, otherwise make it.
const REQUEST: u16 = 1 | 4;
const CHANGE_OR_MAKE: u16 = 0x100 | 0x400;
/// Attributes of an address.
const ADDRESS: u16 = 1;
const LOCAL: u16 = 2;
const LIFETIME: u16 = 6;
/// The address of IPv6 works at once, although another gateway may have had it a moment ago.
const NO_CHECK: u8 = 2;
/// How long the system may take to answer, which it does at once.
const TIMEOUT: Duration = Duration::from_secs(1);

const EVERYBODY: [u8; 6] = [0xff; 6];
/// All computers of the network, for IPv6.
const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const ALL_NODES_MAC: [u8; 6] = [0x33, 0x33, 0, 0, 0, 1];

fn interface(name: &str) -> io::Result<NetworkInterface> {
  let found = interfaces().into_iter().find(|one| one.name == name);
  found.ok_or_else(|| io::Error::other(format!("there is no interface {name}")))
}

fn octets(address: IpAddr) -> Vec<u8> {
  match address {
    IpAddr::V4(address) => address.octets().to_vec(),
    IpAddr::V6(address) => address.octets().to_vec(),
  }
}

fn add_attribute(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
  let length = u16::try_from(value.len() + 4).unwrap_or(u16::MAX);
  message.extend(length.to_ne_bytes());
  message.extend(kind.to_ne_bytes());
  message.extend(value);
  message.resize(message.len().next_multiple_of(4), 0);
}

/// Everything behind the length, which comes first.
fn write(kind: u16, flags: u16, shared: &SharedAddress, index: u32, lasts: Option<u32>) -> Vec<u8> {
  let mut message = Vec::new();
  message.extend(kind.to_ne_bytes());
  message.extend(flags.to_ne_bytes());
  // The number of the message, and who sent it.
  message.extend(1_u32.to_ne_bytes());
  message.extend(0_u32.to_ne_bytes());
  let (family, no_check) = match shared.address {
    IpAddr::V4(_) => (AddressFamily::INET, 0),
    IpAddr::V6(_) => (AddressFamily::INET6, NO_CHECK),
  };
  let family = u8::try_from(family.as_raw()).unwrap_or_default();
  // The last one is how far it is known: everywhere.
  message.extend([family, shared.prefix, no_check, 0]);
  message.extend(index.to_ne_bytes());
  let address = octets(shared.address);
  // The length in front counts, so everything after it is at a multiple of four.
  add_attribute(&mut message, LOCAL, &address);
  add_attribute(&mut message, ADDRESS, &address);
  if let Some(lasts) = lasts {
    // Preferred, valid, and two that only the system writes.
    let times = [lasts, lasts, 0, 0].map(u32::to_ne_bytes);
    add_attribute(&mut message, LIFETIME, times.as_flattened());
  }
  let length = u32::try_from(message.len() + 4).unwrap_or(u32::MAX);
  let mut whole = length.to_ne_bytes().to_vec();
  whole.extend(message);
  whole
}

/// The number of an error stands behind the head, negative, and zero when all is well.
fn read_answer(answer: &[u8]) -> io::Result<()> {
  let part = |from: usize| answer.get(from..)?.first_chunk::<4>().copied();
  let kind = answer.get(4..).and_then(|rest| rest.first_chunk::<2>());
  let is_error = kind.is_some_and(|kind| u16::from_ne_bytes(*kind) == ERROR);
  match part(16).filter(|_| is_error).map(i32::from_ne_bytes) {
    Some(0) => Ok(()),
    Some(number) => Err(io::Error::from_raw_os_error(number.saturating_abs())),
    None => Err(io::Error::other("the system gave a strange answer")),
  }
}

fn ask(message: &[u8]) -> io::Result<()> {
  let (kind, flags) = (SocketType::RAW, SocketFlags::CLOEXEC);
  // Without a protocol, it is the one for addresses and routes.
  let socket = socket_with(AddressFamily::NETLINK, kind, flags, None)?;
  rustix::net::sockopt::set_socket_timeout(
    &socket,
    rustix::net::sockopt::Timeout::Recv,
    Some(TIMEOUT),
  )?;
  sendto(
    &socket,
    message,
    SendFlags::empty(),
    &SocketAddrNetlink::new(0, 0),
  )?;
  let mut answer = [0; 1024];
  let (length, _) = recv(&socket, &mut answer, RecvFlags::empty())?;
  read_answer(answer.get(..length).unwrap_or_default())
}

/// The address is here from now on, or a little longer if it was here already.
pub fn take(shared: &SharedAddress, lasts: Duration) -> io::Result<()> {
  let index = interface(&shared.interface)?.index;
  let lasts = u32::try_from(lasts.as_secs()).unwrap_or(u32::MAX);
  let flags = REQUEST | CHANGE_OR_MAKE;
  ask(&write(NEW_ADDRESS, flags, shared, index, Some(lasts)))
}

pub fn give_back(shared: &SharedAddress) -> io::Result<()> {
  let index = interface(&shared.interface)?.index;
  ask(&write(DELETE_ADDRESS, REQUEST, shared, index, None))
}

/// Says to all neighbours whose card has the address now. Otherwise they go on sending to the
/// gateway before until they ask again, which can take minutes.
pub fn announce(shared: &SharedAddress) -> io::Result<()> {
  let interface = interface(&shared.interface)?;
  let Some(card) = interface.mac.filter(|_| !interface.is_loopback()) else {
    // Without cards, there is nobody to tell.
    return Ok(());
  };
  let card = card.octets();
  let frame = match shared.address {
    IpAddr::V4(address) => arp(address, card),
    IpAddr::V6(address) => advertisement(address, card),
  };
  let Channel::Ethernet(mut sender, _) = channel(&interface, Config::default())? else {
    return Err(io::Error::other("no way to tell the neighbours"));
  };
  let sent = sender.send_to(&frame, None);
  sent.unwrap_or_else(|| Err(io::Error::other("no room for a packet")))
}

/// A request for the own address, which all understand as news (RFC 5227).
fn arp(address: Ipv4Addr, card: [u8; 6]) -> Vec<u8> {
  let mut frame = [EVERYBODY, card].concat();
  // ARP, for Ethernet and IPv4 with the lengths of their addresses, and a request.
  frame.extend([8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
  frame.extend(card);
  frame.extend(address.octets());
  frame.extend([0; 6]);
  frame.extend(address.octets());
  frame.resize(60, 0);
  frame
}

/// An advertisement that nobody asked for, which replaces what the neighbours know (RFC 4861).
fn advertisement(address: Ipv6Addr, card: [u8; 6]) -> Vec<u8> {
  let mut message = vec![136, 0, 0, 0, 0x20, 0, 0, 0];
  message.extend(address.octets());
  message.extend([2, 1]);
  message.extend(card);
  let length = u16::try_from(message.len()).unwrap_or_default();
  let mut counted = [address.octets(), ALL_NODES.octets()].concat();
  counted.extend(u32::from(length).to_be_bytes());
  counted.extend([0, 0, 0, 58]);
  counted.extend(&message);
  let sum = checksum(&counted).to_be_bytes();
  if let Some(place) = message.get_mut(2..4) {
    place.copy_from_slice(&sum);
  }
  let mut frame = [ALL_NODES_MAC, card].concat();
  frame.extend([0x86, 0xdd, 0x60, 0, 0, 0]);
  frame.extend(length.to_be_bytes());
  // ICMPv6, and the limit that shows that no router was between.
  frame.extend([58, 255]);
  frame.extend(address.octets());
  frame.extend(ALL_NODES.octets());
  frame.extend(message);
  frame
}

/// As in RFC 1071.
fn checksum(bytes: &[u8]) -> u16 {
  let pairs = bytes.chunks(2).map(|pair| {
    let (high, low) = (pair.first(), pair.get(1));
    let byte = |one: Option<&u8>| u32::from(one.copied().unwrap_or_default());
    (byte(high) << 8) | byte(low)
  });
  let mut sum: u32 = pairs.sum();
  while sum > 0xffff {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  !u16::try_from(sum).unwrap_or_default()
}

#[cfg(test)]
mod tests {
  use super::*;

  fn shared(address: &str) -> SharedAddress {
    SharedAddress {
      address: address.parse().expect("an address"),
      prefix: 24,
      interface: "eth0".to_owned(),
      first: None,
      gateways: Vec::new(),
    }
  }

  #[test]
  fn a_message_says_its_length_and_all_attributes_are_aligned() {
    let message = write(NEW_ADDRESS, REQUEST, &shared("192.0.2.1"), 7, Some(2));
    assert_eq!(message.len(), 16 + 8 + 8 + 8 + 20);
    let length = message.first_chunk().copied().expect("a length");
    assert_eq!(u32::from_ne_bytes(length), 60);
    let message = write(DELETE_ADDRESS, REQUEST, &shared("2001:db8::1"), 7, None);
    assert_eq!(message.len(), 16 + 8 + 20 + 20);
    assert_eq!(message.get(16..20), Some(&[10, 24, NO_CHECK, 0][..]));
  }

  #[test]
  fn an_answer_is_good_or_an_error_of_the_system() {
    let answer = |kind: u16, number: i32| {
      let mut bytes = vec![36, 0, 0, 0];
      bytes.extend(kind.to_ne_bytes());
      bytes.extend([0; 10]);
      bytes.extend(number.to_ne_bytes());
      bytes
    };
    read_answer(&answer(ERROR, 0)).expect("a good one");
    let error = read_answer(&answer(ERROR, -1)).expect_err("not allowed");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    read_answer(&answer(3, 0)).expect_err("a strange one");
    for length in 0..20 {
      let whole = answer(ERROR, 0);
      read_answer(whole.get(..length).expect("a part")).expect_err("cut");
    }
  }

  #[test]
  fn neighbours_hear_the_address_and_the_card() {
    let card = [2, 0, 0, 0, 0, 1];
    let frame = arp(Ipv4Addr::new(192, 0, 2, 1), card);
    assert_eq!((frame.len(), frame.get(12..14)), (60, Some(&[8, 6][..])));
    assert_eq!(frame.get(28..32), Some(&[192, 0, 2, 1][..]));
    assert_eq!(frame.get(38..42), Some(&[192, 0, 2, 1][..]));

    let address: Ipv6Addr = "2001:db8::1".parse().expect("an address");
    let frame = advertisement(address, card);
    assert_eq!(frame.len(), 14 + 40 + 32);
    // With its own checksum in it, the sum of everything is zero.
    let message = frame.get(54..).expect("a message");
    let mut counted = [address.octets(), ALL_NODES.octets()].concat();
    counted.extend([0, 0, 0, 32, 0, 0, 0, 58]);
    counted.extend(message);
    assert_eq!(checksum(&counted), 0);
  }
}
