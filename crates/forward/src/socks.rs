//! SOCKS5 (RFC 1928), with names and passwords (RFC 1929).

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Destination, Refusal};

const VERSION: u8 = 5;
const NO_SIGN_IN: u8 = 0;
const PASSWORD: u8 = 2;
const NOTHING_FITS: u8 = 0xff;
const CONNECT: u8 = 1;
const IPV4: u8 = 1;
const NAME: u8 = 3;
const IPV6: u8 = 4;

/// How a client starts.
#[derive(Debug, Eq, PartialEq)]
pub enum Asked {
  /// Without saying who it is.
  Nothing,
  /// Its name and password. It waits for [`welcome`].
  Password(String, String),
  /// It can't do what we need, and knows it already.
  Unable,
}

/// What a client hears in the end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksAnswer {
  Connected,
  Refused(Refusal),
  /// It wants something else than a connection.
  OtherCommand,
  OtherAddress,
}

fn nonsense() -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, "this is not SOCKS5")
}

/// Agrees on how the client says who it is.
///
/// # Errors
/// When the connection breaks, or this isn't SOCKS5.
pub async fn greet<S>(client: &mut S, needs_password: bool) -> io::Result<Asked>
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  if client.read_u8().await? != VERSION {
    return Err(nonsense());
  }
  let ways = read_short(client).await?;
  let way = if !needs_password && ways.contains(&NO_SIGN_IN) {
    NO_SIGN_IN
  } else if ways.contains(&PASSWORD) {
    PASSWORD
  } else {
    NOTHING_FITS
  };
  client.write_all(&[VERSION, way]).await?;
  client.flush().await?;
  match way {
    NO_SIGN_IN => Ok(Asked::Nothing),
    PASSWORD => {
      if client.read_u8().await? != 1 {
        return Err(nonsense());
      }
      let mut text = async || {
        let text = String::from_utf8(read_short(client).await?);
        text.map_err(|_| nonsense())
      };
      Ok(Asked::Password(text().await?, text().await?))
    }
    _ => Ok(Asked::Unable),
  }
}

/// Up to 255 bytes, with their number in front.
async fn read_short(client: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
  let length = client.read_u8().await?;
  let mut bytes = vec![0; usize::from(length)];
  client.read_exact(&mut bytes).await?;
  Ok(bytes)
}

/// Whether the password was right.
///
/// # Errors
/// When the connection breaks.
pub async fn welcome(client: &mut (impl AsyncWrite + Unpin), is_good: bool) -> io::Result<()> {
  client.write_all(&[1, u8::from(!is_good)]).await?;
  client.flush().await
}

/// Where the client wants to go. `Err` is what to answer.
///
/// # Errors
/// When the connection breaks, or this isn't SOCKS5.
pub async fn read_request(
  client: &mut (impl AsyncRead + Unpin),
) -> io::Result<Result<Destination, SocksAnswer>> {
  let mut head = [0; 4];
  client.read_exact(&mut head).await?;
  let [version, command, _, kind] = head;
  if version != VERSION {
    return Err(nonsense());
  }
  let host = match kind {
    IPV4 => Ipv4Addr::from_bits(client.read_u32().await?).to_string(),
    IPV6 => Ipv6Addr::from_bits(client.read_u128().await?).to_string(),
    NAME => match String::from_utf8(read_short(client).await?) {
      Ok(name) => name,
      Err(_) => return Ok(Err(SocksAnswer::Refused(Refusal::Malformed))),
    },
    _ => return Ok(Err(SocksAnswer::OtherAddress)),
  };
  let port = client.read_u16().await?;
  if command != CONNECT {
    return Ok(Err(SocksAnswer::OtherCommand));
  }
  let to = Destination::read(&host, port);
  Ok(to.ok_or(SocksAnswer::Refused(Refusal::Malformed)))
}

/// Tells the client how it ended.
///
/// # Errors
/// When the connection breaks.
pub async fn answer(client: &mut (impl AsyncWrite + Unpin), answer: SocksAnswer) -> io::Result<()> {
  let code = match answer {
    SocksAnswer::Connected => 0,
    SocksAnswer::Refused(refusal) => match refusal {
      Refusal::Client
      | Refusal::SignIn
      | Refusal::NotAllowed
      | Refusal::Private
      | Refusal::Rule
      | Refusal::Next => 2,
      Refusal::Name | Refusal::Timeout => 4,
      Refusal::Unreachable => 5,
      Refusal::Malformed | Refusal::NoSignIn | Refusal::TooMany | Refusal::TooFast => 1,
    },
    SocksAnswer::OtherCommand => 7,
    SocksAnswer::OtherAddress => 8,
  };
  // The address is ours, and nobody needs it.
  let bytes = [VERSION, code, 0, IPV4, 0, 0, 0, 0, 0, 0];
  client.write_all(&bytes).await?;
  client.flush().await
}

#[cfg(test)]
mod tests {
  use tokio::io::duplex;

  use super::*;

  async fn greeted(bytes: &[u8], needs_password: bool) -> (io::Result<Asked>, Vec<u8>) {
    let (mut ours, mut theirs) = duplex(1000);
    theirs.write_all(bytes).await.expect("room");
    theirs.shutdown().await.expect("an end");
    let asked = greet(&mut ours, needs_password).await;
    drop(ours);
    let mut said = Vec::new();
    theirs.read_to_end(&mut said).await.expect("bytes");
    (asked, said)
  }

  #[tokio::test]
  async fn asks_for_a_password_only_where_it_needs_one() {
    let (asked, said) = greeted(&[5, 2, 0, 2], false).await;
    assert_eq!((asked.expect("fine"), said), (Asked::Nothing, vec![5, 0]));
    let signed = [&[5, 2, 0, 2, 1, 3][..], b"ann", &[2], b"pw"].concat();
    let (asked, said) = greeted(&signed, true).await;
    let ann = Asked::Password("ann".into(), "pw".into());
    assert_eq!((asked.expect("fine"), said), (ann, vec![5, 2]));
    let (asked, said) = greeted(&[5, 1, 0], true).await;
    assert_eq!((asked.expect("fine"), said), (Asked::Unable, vec![5, 0xff]));
  }

  #[tokio::test]
  async fn whatever_is_cut_or_something_else_is_an_error() {
    let good = [&[5, 1, 2, 1, 3][..], b"ann", &[2], b"pw"].concat();
    for end in 0..good.len() {
      let cut = good.get(..end).expect("a part");
      assert!(greeted(cut, true).await.0.is_err(), "{end}");
    }
    for other in [&b"GET / HTTP/1.1"[..], &[4, 1, 0, 80], &[5, 1, 2, 9, 0, 0]] {
      assert!(greeted(other, true).await.0.is_err());
    }
  }

  #[tokio::test]
  async fn reads_all_three_kinds_of_destinations() {
    let name = [&[5, 1, 0, 3, 11][..], b"Example.com", &[1, 187]].concat();
    let ipv6 = [&[5, 1, 0, 4][..], &[0; 15], &[1, 0, 80]].concat();
    for (bytes, wanted) in [
      (name.as_slice(), "example.com:443"),
      (&[5, 1, 0, 1, 192, 0, 2, 1, 0, 80], "192.0.2.1:80"),
      (&ipv6, "[::1]:80"),
    ] {
      let to = read_request(&mut &*bytes).await.expect("a request");
      assert_eq!(to.expect("a destination").to_string(), wanted);
      for end in 0..bytes.len() {
        let mut cut = bytes.get(..end).expect("a part");
        assert!(read_request(&mut cut).await.is_err(), "{wanted} {end}");
      }
    }
  }

  #[tokio::test]
  async fn refuses_other_commands_and_kinds() {
    let malformed = SocksAnswer::Refused(Refusal::Malformed);
    for (bytes, wanted) in [
      (
        &[5, 2, 0, 1, 1, 2, 3, 4, 0, 80][..],
        SocksAnswer::OtherCommand,
      ),
      (&[5, 3, 0, 1, 1, 2, 3, 4, 0, 80], SocksAnswer::OtherCommand),
      (&[5, 1, 0, 2, 1, 2, 3, 4, 0, 80], SocksAnswer::OtherAddress),
      (&[5, 1, 0, 1, 1, 2, 3, 4, 0, 0], malformed),
      (&[5, 1, 0, 3, 0, 0, 80], malformed),
      (&[5, 1, 0, 3, 1, 0xff, 0, 80], malformed),
      (
        &[5, 1, 0, 3, 5, b'1', b'2', b'7', b'.', b'1', 0, 80],
        malformed,
      ),
    ] {
      let to = read_request(&mut &*bytes).await.expect("a request");
      assert_eq!(to, Err(wanted), "{bytes:?}");
    }
  }
}
