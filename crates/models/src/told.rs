//! An answer on its way to the client, word by word.

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Bytes, BytesMut};
use http_body::{Body as HttpBody, Frame};
use limentin_ai::{Events, Said, Stream, listen};
use limentin_http::Body;

use crate::account::Account;

/// Of one event. A picture can be one.
const LARGEST_EVENT: usize = 32 * 1024 * 1024;
/// What waits for the first word. Nobody has so much to say before it.
const MOST_HELD: usize = 1024 * 1024;

/// What came of a stream, in the words for the client.
pub struct Heard {
  events: Events,
  translator: Option<Stream>,
  /// The client doesn't know that we ask for the number of tokens.
  hides_usage: bool,
  ready: BytesMut,
  has_begun: bool,
}

impl Heard {
  pub fn new(translator: Option<Stream>, hides_usage: bool) -> Self {
    Self {
      events: Events::new(LARGEST_EVENT),
      translator,
      hides_usage,
      ready: BytesMut::new(),
      has_begun: false,
    }
  }

  /// Returns whether the answer has begun.
  ///
  /// # Errors
  /// When the provider gives up before that, or nobody can read what it sends.
  pub fn hear(&mut self, data: &[u8], account: &mut Account) -> Result<bool, String> {
    self.events.add(data);
    for event in self.events.by_ref() {
      match listen(&event, &mut account.tokens) {
        Said::Usage if self.hides_usage => continue,
        Said::Nothing | Said::Usage => {}
        Said::Word(length) => {
          account.words = account.words.saturating_add(length);
          account.first_word();
          self.has_begun = true;
        }
        // Later, the client has to know it.
        Said::Trouble(why) if !self.has_begun => return Err(why),
        Said::Trouble(_) => {}
      }
      match &mut self.translator {
        Some(translator) => self.ready.extend_from_slice(&translator.translate(&event)),
        None => self.ready.extend_from_slice(&event.raw),
      }
    }
    if self.events.is_too_long() {
      return Err("an event is too long".to_owned());
    }
    Ok(self.has_begun || self.ready.len() > MOST_HELD)
  }

  fn take(&mut self) -> Option<Bytes> {
    (!self.ready.is_empty()).then(|| self.ready.split().freeze())
  }

  /// What nobody could read, when nothing more comes.
  fn rest(&mut self) -> Bytes {
    let rest = self.events.take_rest();
    if self.translator.is_some() {
      return Bytes::new();
    }
    rest
  }
}

pub struct Telling {
  /// Nothing when it is over.
  body: Option<Body>,
  heard: Heard,
  account: Account,
}

impl Telling {
  pub fn new(body: Body, heard: Heard, account: Account) -> Self {
    Self {
      body: Some(body),
      heard,
      account,
    }
  }
}

impl HttpBody for Telling {
  type Data = Bytes;
  type Error = Box<dyn std::error::Error + Send + Sync>;

  fn poll_frame(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
    let this = self.get_mut();
    loop {
      if let Some(ready) = this.heard.take() {
        return Poll::Ready(Some(Ok(Frame::data(ready))));
      }
      let Some(body) = &mut this.body else {
        return Poll::Ready(None);
      };
      match ready!(Pin::new(body).poll_frame(cx)) {
        Some(Ok(frame)) => {
          if let Some(data) = frame.data_ref()
            && let Err(why) = this.heard.hear(data, &mut this.account)
          {
            this.body = None;
            return Poll::Ready(Some(Err(why.into())));
          }
        }
        Some(Err(error)) => {
          this.body = None;
          return Poll::Ready(Some(Err(error)));
        }
        None => {
          this.body = None;
          this.account.is_whole = true;
          let rest = this.heard.rest();
          if !rest.is_empty() {
            return Poll::Ready(Some(Ok(Frame::data(rest))));
          }
        }
      }
    }
  }
}
