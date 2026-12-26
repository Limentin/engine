//! What goes through a connection between two gateways.

use std::io;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// More is a mistake, and nobody may fill the memory with it.
pub const LARGEST: usize = 16 * 1024 * 1024;
/// Before anybody has said who they are.
const LARGEST_HELLO: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
  Hello,
  /// Needs no answer.
  News,
  Question,
  Answer,
  Ping,
  Pong,
  /// Of a newer version.
  Unknown,
}

impl Kind {
  const ALL: [Self; 6] = [
    Self::Hello,
    Self::News,
    Self::Question,
    Self::Answer,
    Self::Ping,
    Self::Pong,
  ];

  fn number(self) -> u8 {
    let place = Self::ALL.iter().position(|kind| *kind == self);
    place
      .and_then(|place| u8::try_from(place).ok())
      .unwrap_or(u8::MAX)
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Message {
  pub kind: Kind,
  /// Which question an answer belongs to.
  pub id: u64,
  pub body: Bytes,
}

impl Message {
  pub fn new(kind: Kind, id: u64, body: Bytes) -> Self {
    Self { kind, id, body }
  }
}

/// The first message of both sides.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Hello {
  pub name: String,
  /// Another one each time that a gateway starts.
  pub run: u64,
}

pub async fn write(to: &mut (impl AsyncWrite + Unpin), message: &Message) -> io::Result<()> {
  let length = u32::try_from(message.body.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
  let mut head = Vec::with_capacity(13);
  head.extend(length.to_be_bytes());
  head.push(message.kind.number());
  head.extend(message.id.to_be_bytes());
  to.write_all(&head).await?;
  to.write_all(&message.body).await
}

pub async fn read(from: &mut (impl AsyncRead + Unpin), largest: usize) -> io::Result<Message> {
  let length = usize::try_from(from.read_u32().await?).map_err(io::Error::other)?;
  let kind = from.read_u8().await?;
  let id = from.read_u64().await?;
  if length > largest {
    return Err(io::Error::other("a message is too large"));
  }
  let mut body = vec![0; length];
  from.read_exact(&mut body).await?;
  let kind = Kind::ALL.get(usize::from(kind)).copied();
  Ok(Message::new(kind.unwrap_or(Kind::Unknown), id, body.into()))
}

pub async fn say_hello(to: &mut (impl AsyncWrite + Unpin), hello: &Hello) -> io::Result<()> {
  let body = serde_json::to_vec(hello)?;
  write(to, &Message::new(Kind::Hello, 0, body.into())).await?;
  to.flush().await
}

pub async fn hear_hello(from: &mut (impl AsyncRead + Unpin)) -> io::Result<Hello> {
  let message = read(from, LARGEST_HELLO).await?;
  if message.kind != Kind::Hello {
    return Err(io::Error::other("it doesn't say who it is"));
  }
  Ok(serde_json::from_slice(&message.body)?)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn a_message_arrives_as_it_was() {
    let mut line = Vec::new();
    let all = [
      Message::new(Kind::News, 0, Bytes::from_static(b"abc")),
      Message::new(Kind::Answer, 7, Bytes::new()),
    ];
    for message in &all {
      write(&mut line, message).await.expect("room");
    }
    let mut from = line.as_slice();
    for message in &all {
      assert_eq!(read(&mut from, 3).await.expect("a message"), *message);
    }
    for length in 0..line.len() - 13 {
      let mut cut = line.get(..length).expect("a part");
      let first = read(&mut cut, 3).await;
      assert_eq!(first.is_ok(), length >= 16, "{length}");
    }
  }

  #[tokio::test]
  async fn refuses_what_is_too_large_before_it_takes_memory() {
    let mut bytes: &[u8] = &[255, 255, 255, 255, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(read(&mut bytes, LARGEST).await.is_err());
    let mut bytes: &[u8] = &[0, 0, 0, 0, 99, 0, 0, 0, 0, 0, 0, 0, 0];
    let message = read(&mut bytes, LARGEST).await.expect("a message");
    assert_eq!(message.kind, Kind::Unknown);
  }
}
