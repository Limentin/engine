//! Protocols whose clients first ask in plain words whether they may speak TLS.

use std::fmt;
use std::io;

use limentin_config::StartTls;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// How a client of PostgreSQL asks for encryption with Kerberos, which we don't have.
const KERBEROS: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 48];
/// The start of a TLS handshake. PostgreSQL 17 also takes clients that don't ask first.
const HANDSHAKE: u8 = 22;

#[derive(Debug, Eq, PartialEq)]
pub enum Started {
  /// The client asked, and got a yes.
  Asked,
  /// The client started TLS without asking. This is what it already sent.
  AtOnce(Vec<u8>),
}

#[derive(Debug)]
pub enum StartError {
  Io(io::Error),
  NoTls,
}

impl fmt::Display for StartError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Io(error) => write!(f, "{error}"),
      Self::NoTls => f.write_str("it didn't ask for TLS"),
    }
  }
}

impl std::error::Error for StartError {}

impl From<io::Error> for StartError {
  fn from(error: io::Error) -> Self {
    Self::Io(error)
  }
}

/// Answers a client up to the moment in which TLS starts. What comes before it isn't protected, so
/// nothing of it is ever passed on.
///
/// # Errors
/// When the connection breaks, or the client doesn't want TLS.
pub async fn wait_for_tls<S>(stream: &mut S, start: StartTls) -> Result<Started, StartError>
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let mut may_ask_for_kerberos = true;
  loop {
    let mut question = [0; 8];
    stream.read_exact(&mut question).await?;
    if question == start.question() {
      stream.write_all(b"S").await?;
      return Ok(Started::Asked);
    }
    if question.first() == Some(&HANDSHAKE) {
      return Ok(Started::AtOnce(question.to_vec()));
    }
    if question != KERBEROS || !std::mem::replace(&mut may_ask_for_kerberos, false) {
      let _ = stream.write_all(&refusal(start)).await;
      let _ = stream.shutdown().await;
      return Err(StartError::NoTls);
    }
    stream.write_all(b"N").await?;
  }
}

/// An error in the words of the protocol, so that people see why.
fn refusal(start: StartTls) -> Vec<u8> {
  match start {
    StartTls::Postgres => {
      let fields = b"SFATAL\0C28000\0Mthis server needs TLS, connect with sslmode=require\0\0";
      let length = u32::try_from(fields.len() + 4).unwrap_or_default();
      [&b"E"[..], &length.to_be_bytes(), fields].concat()
    }
  }
}

#[cfg(test)]
mod tests {
  use tokio::io::duplex;

  use super::*;

  async fn talk(sent: &[u8]) -> (Result<Started, StartError>, Vec<u8>) {
    let (mut client, mut server) = duplex(1024);
    client.write_all(sent).await.expect("sent");
    client.shutdown().await.expect("a clean end");
    let result = wait_for_tls(&mut server, StartTls::Postgres).await;
    drop(server);
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await.expect("an answer");
    (result, answer)
  }

  #[tokio::test]
  async fn says_yes_to_tls_and_no_to_kerberos() {
    let question = StartTls::Postgres.question();
    let (result, answer) = talk(&question).await;
    assert!(matches!(result, Ok(Started::Asked)));
    assert_eq!(answer, b"S");
    let (result, answer) = talk(&[KERBEROS, question].concat()).await;
    assert!(matches!(result, Ok(Started::Asked)));
    assert_eq!(answer, b"NS");
    let hello = [HANDSHAKE, 3, 1, 0, 200, 1, 0, 0];
    let (result, answer) = talk(&hello).await;
    assert_eq!(result.ok(), Some(Started::AtOnce(hello.to_vec())));
    assert_eq!(answer, b"");
  }

  #[tokio::test]
  async fn refuses_clients_without_tls_in_their_own_words() {
    // The start of a session without TLS, and somebody who only asks for Kerberos.
    for sent in [&[0, 0, 0, 9, 0, 3, 0, 0, 0][..], &KERBEROS.repeat(2)] {
      let (result, answer) = talk(sent).await;
      assert!(matches!(result, Err(StartError::NoTls)));
      let text = String::from_utf8_lossy(&answer);
      assert!(text.contains("needs TLS"), "{text}");
    }
    let (result, _) = talk(&[0, 0, 0]).await;
    assert!(matches!(result, Err(StartError::Io(_))));
  }
}
