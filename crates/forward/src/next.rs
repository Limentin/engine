//! Asks another proxy for a way.

use std::io;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Destination, Refusal};

/// Of its answer, in bytes.
const LONGEST_HEAD: usize = 16 * 1024;

/// The value of `Proxy-Authorization` for a name and a password.
#[must_use]
pub fn sign_in(user: &str, password: &str) -> String {
  let both = BASE64_STANDARD.encode(format!("{user}:{password}"));
  format!("Basic {both}")
}

/// After it, the connection leads to the destination.
///
/// # Errors
/// When it says no, or something else than an answer.
pub async fn ask_next<S>(
  proxy: &mut S,
  to: &Destination,
  authorization: Option<&str>,
) -> Result<(), Refusal>
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let mut question = format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n");
  if let Some(value) = authorization {
    question.push_str("Proxy-Authorization: ");
    question.push_str(value);
    question.push_str("\r\n");
  }
  question.push_str("\r\n");
  let head = async {
    proxy.write_all(question.as_bytes()).await?;
    proxy.flush().await?;
    read_head(proxy).await
  };
  match status(&head.await.map_err(|_| Refusal::Unreachable)?) {
    Some(200..=299) => Ok(()),
    _ => Err(Refusal::Next),
  }
}

/// Byte by byte, because whatever comes after it is no longer from the proxy.
async fn read_head(proxy: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
  let mut head = Vec::new();
  while !head.ends_with(b"\r\n\r\n") {
    if head.len() >= LONGEST_HEAD {
      return Err(io::ErrorKind::InvalidData.into());
    }
    head.push(proxy.read_u8().await?);
  }
  Ok(head)
}

fn status(head: &[u8]) -> Option<u16> {
  let rest = head.strip_prefix(b"HTTP/1.")?;
  let code = rest.get(2..5)?;
  let is_code = rest.get(1) == Some(&b' ') && matches!(rest.get(5), Some(b' ' | b'\r'));
  std::str::from_utf8(code)
    .ok()?
    .parse()
    .ok()
    .filter(|_| is_code)
}

#[cfg(test)]
mod tests {
  use tokio::io::duplex;

  use super::*;

  async fn ask(answer: &str) -> (Result<(), Refusal>, String, String) {
    let (mut ours, mut theirs) = duplex(100_000);
    theirs.write_all(answer.as_bytes()).await.expect("room");
    theirs.shutdown().await.expect("an end");
    let to = Destination::read("Example.com", 443).expect("a destination");
    let result = ask_next(&mut ours, &to, Some(&sign_in("a", "b"))).await;
    let mut rest = String::new();
    ours.read_to_string(&mut rest).await.expect("a text");
    drop(ours);
    let mut asked = String::new();
    theirs.read_to_string(&mut asked).await.expect("a text");
    (result, asked, rest)
  }

  #[tokio::test]
  async fn takes_nothing_of_what_the_destination_says() {
    let (result, asked, rest) = ask("HTTP/1.1 200 Fine\r\nx: y\r\n\r\nhello").await;
    assert_eq!((result, rest.as_str()), (Ok(()), "hello"));
    assert_eq!(
      asked,
      "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
       Proxy-Authorization: Basic YTpi\r\n\r\n"
    );
  }

  #[tokio::test]
  async fn knows_a_no_from_silence_and_nonsense() {
    for (answer, wanted) in [
      ("HTTP/1.1 403 No\r\n\r\n", Refusal::Next),
      ("HTTP/1.1 407\r\n\r\n", Refusal::Next),
      ("HTTP/1.1 2000 x\r\n\r\n", Refusal::Next),
      ("SSH-2.0\r\n\r\n", Refusal::Next),
      ("HTTP/1.1 200 Fine\r\n", Refusal::Unreachable),
      ("", Refusal::Unreachable),
      (&"a".repeat(LONGEST_HEAD + 1), Refusal::Unreachable),
    ] {
      assert_eq!(ask(answer).await.0, Err(wanted), "{:.30}", answer);
    }
  }
}
