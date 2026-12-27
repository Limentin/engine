use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use bytes::Bytes;
use http::HeaderMap;
use http_body_util::BodyExt;
use limentin_base::Level;
use tokio::sync::{Mutex, OwnedSemaphorePermit};
use tokio::time::timeout;

use crate::body::{Changed, Way};
use crate::copy::Copy;
use crate::host::{self, Steps, explain, from_headers, from_reply, to_headers};
use crate::load::{Copies, Kind, Plugin};
use crate::{Body, Caller, Done, Facts, Failed, Message, Next};

/// Where a plugin can take part.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
  Request,
  RequestBody,
  Answer,
  AnswerBody,
  TextMessages,
  BinaryMessages,
  Bytes,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum From {
  Client,
  Server,
}

/// What becomes of a piece, a message or some bytes.
#[derive(Debug, Eq, PartialEq)]
pub enum Change {
  Keep,
  Replace(Vec<u8>),
}

/// One request or connection with one plugin.
#[derive(Clone)]
pub struct Visit(Arc<Inside>);

struct Inside {
  plugin: Arc<Plugin>,
  caller: Arc<dyn Caller>,
  /// Nothing for a service, and after a failure.
  copy: Mutex<Option<Copy>>,
  steps: Steps,
  _place: Option<OwnedSemaphorePermit>,
}

impl Drop for Inside {
  fn drop(&mut self) {
    if let Some(mut copy) = self.copy.get_mut().take()
      && let Kind::File(copies) = &self.plugin.kind
    {
      let state = copy.store.data_mut();
      state.message = None;
      state.facts = Vec::new();
      state.caller = None;
      copies.give_back(copy);
    }
  }
}

enum Call<'a> {
  Begin,
  Request,
  Answer,
  Piece(Way, &'a [u8]),
  End(Way, &'a host::types::Headers),
  Message(From, bool, &'a [u8]),
  Bytes(From, &'a [u8]),
}

type Calling<'a> = Pin<Box<dyn Future<Output = wasmtime::Result<Came>> + Send + 'a>>;

enum Came {
  Nothing,
  Next(host::Next),
  Change(host::Change),
  Body(host::WholeBody),
}

/// In a box, because the compiler can't follow all its lifetimes through the futures around it.
fn call<'a>(copy: &'a mut Copy, what: Call<'a>) -> Calling<'a> {
  Box::pin(try_call(copy, what))
}

async fn try_call(copy: &mut Copy, call: Call<'_>) -> wasmtime::Result<Came> {
  let (plugin, store) = (&copy.bindings, &mut copy.store);
  let who = |from| match from {
    From::Client => host::Side::Client,
    From::Server => host::Side::Server,
  };
  Ok(match call {
    Call::Begin => {
      plugin.call_begin(store).await?;
      Came::Nothing
    }
    Call::Request => Came::Next(plugin.call_on_request(store).await?),
    Call::Answer => Came::Next(plugin.call_on_answer(store).await?),
    Call::Piece(Way::Request, piece) => {
      Came::Change(plugin.call_on_request_body(store, piece).await?)
    }
    Call::Piece(Way::Answer, piece) => {
      Came::Change(plugin.call_on_answer_body(store, piece).await?)
    }
    Call::End(Way::Request, trailers) => {
      Came::Body(plugin.call_on_request_end(store, trailers).await?)
    }
    Call::End(Way::Answer, trailers) => {
      Came::Body(plugin.call_on_answer_end(store, trailers).await?)
    }
    Call::Message(from, is_text, bytes) => Came::Change(
      plugin
        .call_on_message(store, who(from), is_text, bytes)
        .await?,
    ),
    Call::Bytes(from, bytes) => Came::Change(plugin.call_on_bytes(store, who(from), bytes).await?),
  })
}

impl Plugin {
  /// Takes a copy of the plugin for one request or connection.
  ///
  /// # Errors
  /// When there are too many already, or a new one doesn't start.
  pub async fn open(self: &Arc<Self>, caller: Arc<dyn Caller>) -> Result<Visit, Failed> {
    let (copy, steps, place) = match &self.kind {
      Kind::Service(service) => (None, service.steps(), None),
      Kind::File(copies) => {
        let (copy, place) = self.copy(copies).await.map_err(|why| self.failed(why))?;
        let steps = copy.steps;
        (Some(copy), steps, Some(place))
      }
    };
    let visit = Visit(Arc::new(Inside {
      plugin: Arc::clone(self),
      caller,
      steps,
      _place: place,
      copy: Mutex::new(copy),
    }));
    if matches!(self.kind, Kind::File(_)) {
      visit.step(Call::Begin, None).await.1?;
    }
    Ok(visit)
  }

  async fn copy(&self, copies: &Copies) -> Result<(Copy, OwnedSemaphorePermit), String> {
    let place = Arc::clone(&copies.places).try_acquire_owned();
    let place = place.map_err(|_| "all of its copies are busy")?;
    let mut copy = match copies.take() {
      Some(copy) => copy,
      None => copies.makes.copy().await?,
    };
    copy.requests = copy.requests.saturating_add(1);
    Ok((copy, place))
  }

  fn failed(&self, why: String) -> Failed {
    let lasting = &self.shared.lasting;
    lasting.failures.fetch_add(1, Ordering::Relaxed);
    self.shared.say(Level::Error, &format!("failed: {why}"));
    Failed(why)
  }
}

impl Visit {
  #[must_use]
  pub fn plugin(&self) -> &Arc<Plugin> {
    &self.0.plugin
  }

  #[must_use]
  pub fn wants(&self, step: Step) -> bool {
    self.0.steps.contains(match step {
      Step::Request => Steps::REQUEST,
      Step::RequestBody => Steps::REQUEST_BODY,
      Step::Answer => Steps::ANSWER,
      Step::AnswerBody => Steps::ANSWER_BODY,
      Step::TextMessages => Steps::TEXT_MESSAGES,
      Step::BinaryMessages => Steps::BINARY_MESSAGES,
      Step::Bytes => Steps::BYTES,
    })
  }

  /// A copy that failed is thrown away, and nothing more comes of this visit.
  async fn step(
    &self,
    what: Call<'_>,
    message: Option<(Message, Facts)>,
  ) -> (Option<Message>, Result<Came, Failed>) {
    let inside = &*self.0;
    let mut place = inside.copy.lock().await;
    let Some(mut copy) = place.take() else {
      let failed = Failed("it failed before".to_owned());
      return (message.map(|(message, _)| message), Err(failed));
    };
    let state = copy.store.data_mut();
    state.ticks = 0;
    if state.caller.is_none() {
      state.caller = Some(Arc::clone(&inside.caller));
    }
    if let Some((message, facts)) = message {
      state.message = Some(message);
      state.facts = facts;
    }
    copy.store.set_epoch_deadline(1);
    let start = Instant::now();
    let came = timeout(inside.plugin.config.wait, call(&mut copy, what)).await;
    let lasting = &inside.plugin.shared.lasting;
    lasting.steps.fetch_add(1, Ordering::Relaxed);
    let time = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    lasting.microseconds.fetch_add(time, Ordering::Relaxed);
    let message = copy.store.data_mut().message.take();
    let came = match came {
      Ok(Ok(came)) => {
        *place = Some(copy);
        Ok(came)
      }
      Ok(Err(error)) => Err(inside.plugin.failed(explain(&error))),
      Err(_) => Err(inside.plugin.failed("it waited for too long".to_owned())),
    };
    (message, came)
  }

  /// Before the backend gets the request.
  pub async fn request(&self, message: Message, facts: Facts) -> Done {
    self.head(Call::Request, message, facts).await
  }

  /// Before the client gets the answer.
  pub async fn answer(&self, message: Message, facts: Facts) -> Done {
    self.head(Call::Answer, message, facts).await
  }

  async fn head(&self, what: Call<'_>, message: Message, facts: Facts) -> Done {
    let inside = &*self.0;
    if let Kind::Service(service) = &inside.plugin.kind {
      let is_answer = matches!(what, Call::Answer);
      let config = &inside.plugin.config;
      let ask = service.ask(config, &*inside.caller, is_answer, message, &facts);
      let mut done = ask.await;
      let lasting = &inside.plugin.shared.lasting;
      lasting.steps.fetch_add(1, Ordering::Relaxed);
      done.next = done.next.map_err(|Failed(why)| inside.plugin.failed(why));
      return done;
    }
    // Whoever goes on without the plugin goes on with what was there before it.
    let before = inside.plugin.config.pass_on_failure.then(|| Head {
      method: message.method.clone(),
      path: message.path.clone(),
      status: message.status,
      headers: message.headers.clone(),
    });
    let (mut message, came) = self.step(what, Some((message, facts))).await;
    let next = came.and_then(|came| match came {
      Came::Next(host::Next::Answer(reply)) => from_reply(reply)
        .map(Next::Answer)
        .map_err(|why| inside.plugin.failed(why)),
      Came::Next(host::Next::Leave) => Ok(Next::Leave),
      _ => Ok(Next::GoOn),
    });
    if next.is_err()
      && let Some((message, before)) = message.as_mut().zip(before)
    {
      message.method = before.method;
      message.path = before.path;
      message.status = before.status;
      message.headers = before.headers;
      message.pool = None;
    }
    if next.is_err() && message.as_ref().is_some_and(|message| message.has_new_body) {
      // The old one is gone.
      message = None;
    }
    Done { message, next }
  }

  /// The same body, whose pieces go through the plugin.
  #[must_use]
  pub fn change_request(&self, body: Body) -> Body {
    Changed::new(body, self.clone(), Way::Request).boxed_unsync()
  }

  #[must_use]
  pub fn change_answer(&self, body: Body) -> Body {
    Changed::new(body, self.clone(), Way::Answer).boxed_unsync()
  }

  pub(crate) async fn piece(&self, way: Way, piece: &[u8]) -> Result<Change, Failed> {
    let came = self.step(Call::Piece(way, piece), None).await.1?;
    self.change(came)
  }

  pub(crate) async fn end(
    &self,
    way: Way,
    trailers: HeaderMap,
  ) -> Result<(Bytes, HeaderMap), Failed> {
    let trailers = to_headers(&trailers);
    match self.step(Call::End(way, &trailers), None).await.1? {
      Came::Body(body) => {
        let trailers = from_headers(body.trailers);
        let trailers = trailers.map_err(|why| self.0.plugin.failed(why))?;
        Ok((body.bytes.into(), trailers))
      }
      _ => Ok((Bytes::new(), HeaderMap::new())),
    }
  }

  /// A message of a WebSocket. Nothing at all takes it out.
  ///
  /// # Errors
  /// When the connection has to end.
  pub async fn message(&self, from: From, is_text: bool, bytes: &[u8]) -> Result<Change, Failed> {
    let came = self.step(Call::Message(from, is_text, bytes), None).await;
    self.change_or_keep(came.1)
  }

  /// Some bytes of a TCP connection.
  ///
  /// # Errors
  /// When the connection has to end.
  pub async fn bytes(&self, from: From, bytes: &[u8]) -> Result<Change, Failed> {
    let came = self.step(Call::Bytes(from, bytes), None).await;
    self.change_or_keep(came.1)
  }

  /// Messages and bytes go on without a plugin that failed, if the config says so. A body can't:
  /// the plugin may still have had a part of it.
  fn change_or_keep(&self, came: Result<Came, Failed>) -> Result<Change, Failed> {
    match came {
      Ok(came) => self.change(came),
      Err(_) if self.0.plugin.config.pass_on_failure => Ok(Change::Keep),
      Err(failed) => Err(failed),
    }
  }

  /// Tells the plugin about a connection, which has no request.
  pub async fn know(&self, facts: Facts) {
    if let Some(copy) = &mut *self.0.copy.lock().await {
      copy.store.data_mut().facts = facts;
    }
  }

  fn change(&self, came: Came) -> Result<Change, Failed> {
    match came {
      Came::Change(host::Change::Replace(bytes)) => Ok(Change::Replace(bytes)),
      Came::Change(host::Change::Stop(why)) => {
        self
          .0
          .plugin
          .shared
          .say(Level::Error, &format!("stopped it: {why}"));
        Err(Failed(why))
      }
      _ => Ok(Change::Keep),
    }
  }
}

struct Head {
  method: http::Method,
  path: String,
  status: Option<http::StatusCode>,
  headers: HeaderMap,
}
