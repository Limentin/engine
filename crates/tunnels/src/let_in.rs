//! Connections that don't start with HTTP: SOCKS5, and clients that don't know that we are here.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use limentin_config::Transparent;
use limentin_forward::{
  Asked, Destination, Host, Refusal, SocksAnswer, greet, read_request, sign_in, welcome,
};
use limentin_stream::{Rewind, read_hello};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::answer::{carry_bytes, check_password};
use crate::visit::Visit;
use crate::{Caller, Guard, House, Leave, Proxy, Rooms};

const SOCKS5: u8 = 5;
/// The first byte of TLS.
const HANDSHAKE: u8 = 22;
/// Of a request, in bytes.
const LARGEST_HEAD: usize = 16 * 1024;

/// Serves a connection of a proxy that [needs a look](Proxy::needs_a_look). Returns those that speak
/// HTTP with it. Every other one gets `limit` until it has said what it wants.
///
/// # Errors
/// Says why the connection was refused.
pub async fn let_in(
  mut client: TcpStream,
  proxy: &Arc<Proxy>,
  house: Arc<dyn House>,
  caller: Caller,
  guard: Guard,
  leave: Leave,
  limit: Duration,
) -> Result<Option<TcpStream>, String> {
  let how = proxy.config.transparent;
  if how.is_none() {
    let mut first = [0];
    let looked = timeout(limit, client.peek(&mut first)).await;
    let looked = looked.map_err(|_| "it says nothing".to_owned())?;
    looked.map_err(|error| error.to_string())?;
    if first != [SOCKS5] {
      return Ok(proxy.config.http.then_some(client));
    }
  }
  let rooms = house.rooms().ok_or("the gateway stops")?;
  let protocol = if how.is_some() {
    "transparent"
  } else {
    "socks5"
  };
  let mut visit = Visit::new(proxy, house, caller, protocol);
  let found = match how {
    None => socks(&mut client, proxy, &*rooms, &mut visit, limit).await,
    Some(how) => meant(&mut client, how, proxy, &*rooms, &mut visit, limit).await,
  };
  drop(rooms);
  match found {
    Ok((server, head)) => {
      let client = Rewind::new(head, client);
      carry_bytes(client, server, visit, proxy.config.idle, leave).await;
      drop(guard);
      Ok(None)
    }
    Err(No::Refused(why)) => {
      visit.is_refused(why);
      Err(why.to_string())
    }
    Err(No::Broken(error)) => {
      visit.is_refused(Refusal::Malformed);
      Err(error.to_string())
    }
  }
}

enum No {
  Refused(Refusal),
  Broken(io::Error),
}

impl From<Refusal> for No {
  fn from(why: Refusal) -> Self {
    Self::Refused(why)
  }
}

impl From<io::Error> for No {
  fn from(error: io::Error) -> Self {
    Self::Broken(error)
  }
}

/// The connection to the server, and what the client said before it.
type Way = (limentin_upstream::Stream, Vec<u8>);

async fn in_time<T, E: Into<No>>(
  limit: Duration,
  work: impl Future<Output = Result<T, E>>,
) -> Result<T, No> {
  let done = timeout(limit, work).await;
  let late = |_| No::Broken(io::Error::new(io::ErrorKind::TimedOut, "it takes too long"));
  done.map_err(late)?.map_err(Into::into)
}

async fn socks(
  client: &mut TcpStream,
  proxy: &Proxy,
  rooms: &dyn Rooms,
  visit: &mut Visit,
  limit: Duration,
) -> Result<Way, No> {
  visit.enter(proxy)?;
  let sign_in_with = &proxy.config.sign_in;
  let needs_password = sign_in_with.is_needed();
  let asked = async {
    match greet(client, needs_password).await? {
      Asked::Nothing => {}
      Asked::Unable => return Err(Refusal::SignIn.into()),
      Asked::Password(user, password) => {
        if needs_password {
          let sent = sign_in(&user, &password);
          visit.user = check_password(sign_in_with, rooms, &sent).await;
        }
        let is_good = !needs_password || visit.user.is_some();
        welcome(client, is_good).await?;
        if !is_good {
          return Err(Refusal::SignIn.into());
        }
      }
    }
    Ok::<_, No>(read_request(client).await?)
  };
  let to = match in_time(limit, asked).await? {
    Ok(to) => to,
    Err(why) => {
      in_time(limit, limentin_forward::answer(client, why)).await?;
      return Err(Refusal::Malformed.into());
    }
  };
  let reached = async {
    let allowed = visit.decide(rooms, proxy, to.clone(), false)?;
    proxy.reach(&to, &allowed, &visit.caller).await
  };
  let reached = reached.await;
  let answer = match &reached {
    Ok(_) => SocksAnswer::Connected,
    Err(why) => SocksAnswer::Refused(*why),
  };
  in_time(limit, limentin_forward::answer(client, answer)).await?;
  let (server, address) = reached?;
  visit.has_reached(address);
  Ok((server, Vec::new()))
}

/// Finds out where a client wanted to go that knows nothing of us.
async fn meant(
  client: &mut TcpStream,
  how: Transparent,
  proxy: &Proxy,
  rooms: &dyn Rooms,
  visit: &mut Visit,
  limit: Duration,
) -> Result<Way, No> {
  visit.enter(proxy)?;
  let address = match how {
    Transparent::Redirect => address_before(client)?,
    Transparent::Tproxy => client.local_addr()?,
  };
  let address = SocketAddr::new(address.ip().to_canonical(), address.port());
  if address == visit.caller.local && how == Transparent::Redirect {
    // Nobody brought it here. It would go in circles.
    return Err(Refusal::Malformed.into());
  }
  let to = Destination {
    host: Host::Address(address.ip()),
    port: address.port(),
  };
  let mut head = Vec::new();
  let to = match visit.decide(rooms, proxy, to.clone(), false) {
    // The address alone is enough, so also protocols where the server speaks first get through.
    Ok(_) => to,
    Err(Refusal::NotAllowed) => {
      let name = in_time(limit, read_name(client, &mut head)).await?;
      Destination::read(&name, address.port()).ok_or(Refusal::Malformed)?
    }
    Err(why) => return Err(why.into()),
  };
  // Anybody can claim a name, so the connection goes where the name leads, not to the address.
  let allowed = visit.decide(rooms, proxy, to.clone(), false)?;
  let (server, address) = proxy.reach(&to, &allowed, &visit.caller).await?;
  visit.has_reached(address);
  Ok((server, head))
}

/// The name in the first bytes of a client, of TLS or HTTP. `head` keeps them.
async fn read_name(
  client: &mut (impl AsyncRead + Unpin),
  head: &mut Vec<u8>,
) -> Result<String, No> {
  head.push(client.read_u8().await?);
  if head.as_slice() == [HANDSHAKE] {
    let hello = read_hello(client, head).await;
    let hello = hello.map_err(|_| Refusal::Malformed)?;
    return hello.host.ok_or_else(|| Refusal::NotAllowed.into());
  }
  loop {
    if let Some(end) = head.windows(4).position(|end| end == b"\r\n\r\n") {
      let head = head.get(..end).unwrap_or_default();
      return host_in(head).ok_or_else(|| Refusal::NotAllowed.into());
    }
    if head.len() >= LARGEST_HEAD {
      return Err(Refusal::Malformed.into());
    }
    if client.read_buf(head).await? == 0 {
      return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
  }
}

/// The host of an HTTP request, without the port. `None` if there isn't exactly one.
fn host_in(head: &[u8]) -> Option<String> {
  let head = std::str::from_utf8(head).ok()?;
  let mut lines = head.split("\r\n");
  let first = lines.next()?;
  first
    .rsplit_once(' ')
    .filter(|(_, version)| version.starts_with("HTTP/1."))?;
  let mut hosts = lines.filter_map(|line| {
    let (name, value) = line.split_once(':')?;
    name.eq_ignore_ascii_case("host").then(|| value.trim())
  });
  let host = hosts.next().filter(|_| hosts.next().is_none())?;
  let is_port = |port: &str| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit());
  let host = match host.rsplit_once(':') {
    Some((host, port)) if is_port(port) => host,
    _ => host,
  };
  Some(host.to_owned())
}

/// Where a connection went before the system redirected it.
#[cfg(target_os = "linux")]
fn address_before(client: &TcpStream) -> io::Result<SocketAddr> {
  let socket = socket2::SockRef::from(client);
  let before = if client.local_addr()?.is_ipv4() {
    socket.original_dst_v4()
  } else {
    socket.original_dst_v6()
  };
  let unknown = || io::Error::other("nobody knows where it wanted to go");
  before
    .map_err(|_| unknown())?
    .as_socket()
    .ok_or_else(unknown)
}

#[cfg(not(target_os = "linux"))]
fn address_before(_: &TcpStream) -> io::Result<SocketAddr> {
  Err(io::Error::other("only Linux can do it"))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_request_names_one_host() {
    let host = |rest: &str| host_in(format!("GET / HTTP/1.1\r\n{rest}").as_bytes());
    assert_eq!(host("Host: a.com").as_deref(), Some("a.com"));
    assert_eq!(
      host("accept: */*\r\nhOst:a.com:8080").as_deref(),
      Some("a.com")
    );
    assert_eq!(host("Host: [::1]:80").as_deref(), Some("[::1]"));
    assert_eq!(host("Host: a.com\r\nHost: b.com"), None);
    assert_eq!(host("accept: */*"), None);
    assert_eq!(host_in(b"SSH-2.0-x\r\nHost: a.com"), None);
    assert_eq!(host_in(b"GET / HTTP/1.1\r\nHost: \xff"), None);
  }

  #[tokio::test]
  async fn what_is_read_for_the_name_is_kept() {
    let text = b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\nand more";
    for cut in 1..text.len() {
      let (start, end) = text.split_at(cut);
      let mut client = start.chain(end);
      let mut head = Vec::new();
      let name = read_name(&mut client, &mut head).await;
      assert!(matches!(name.as_deref(), Ok("a.com")), "{cut}");
      assert!(text.starts_with(&head));
    }
  }

  #[tokio::test]
  async fn a_head_without_an_end_is_refused() {
    let endless = tokio::io::repeat(b'a');
    let mut head = Vec::new();
    let name = read_name(&mut { endless }, &mut head).await;
    assert!(matches!(name, Err(No::Refused(Refusal::Malformed))));
    let mut head = Vec::new();
    let name = read_name(&mut b"GET / HT".as_slice(), &mut head).await;
    assert!(matches!(name, Err(No::Broken(_))));
  }
}
