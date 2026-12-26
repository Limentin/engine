//! Asks an endpoint picker which server of a pool should get a request, and tells it later what
//! came of that.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http::request::Parts;
use http::uri::PathAndQuery;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use limentin_ai::{
  HeaderChanges, Hearing, PICKED, PICKER_PATH, Verdict, tell_answer, tell_answer_body,
  tell_request, tell_request_body,
};
use limentin_config::Picker;
use limentin_http::{Body, full};
use tokio::sync::mpsc::{Receiver, Sender, channel};
use tokio::time::timeout;

use crate::{Errand, Post};

/// Messages that wait for a slow picker. It learns nothing more when there are too many, because
/// the answer never waits for it.
const MOST_WAITING: usize = 256;
/// How long a picker may go on after the answer is over.
const FAREWELL: Duration = Duration::from_secs(5);

/// What a picker says about a request.
pub enum Pick {
  To(Picked),
  /// It answers itself.
  Refused(Response<Body>),
}

pub struct Picked {
  /// The servers, the best one first.
  pub servers: Vec<SocketAddr>,
  /// What the server gets.
  pub body: Bytes,
  pub talk: Talk,
}

/// The rest of the conversation about a request.
pub struct Talk {
  sender: Sender<Bytes>,
  answers: Body,
}

/// Messages on their way to a picker.
struct Outbox {
  first: VecDeque<Bytes>,
  later: Receiver<Bytes>,
}

impl HttpBody for Outbox {
  type Data = Bytes;
  type Error = Box<dyn std::error::Error + Send + Sync>;

  fn poll_frame(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
    let this = self.get_mut();
    let next = match this.first.pop_front() {
      Some(message) => Some(message),
      None => ready!(this.later.poll_recv(cx)),
    };
    Poll::Ready(next.map(|message| Ok(Frame::data(message))))
  }
}

fn pairs(headers: &HeaderMap) -> impl Iterator<Item = (&str, &[u8])> {
  let all = headers.iter();
  all.map(|(name, value)| (name.as_str(), value.as_bytes()))
}

/// The head and the body of a request, for the picker.
fn question(parts: &Parts, path: &PathAndQuery, body: &[u8]) -> VecDeque<Bytes> {
  let host = parts.headers.get(header::HOST);
  let special = [
    (":method", parts.method.as_str().as_bytes()),
    (":path", path.as_str().as_bytes()),
    (":scheme", b"http"),
    (":authority", host.map_or(&b""[..], HeaderValue::as_bytes)),
  ];
  let head = tell_request(
    special.into_iter().chain(pairs(&parts.headers)),
    body.is_empty(),
  );
  let mut messages = VecDeque::from([head]);
  if !body.is_empty() {
    messages.extend(tell_request_body(body));
  }
  messages
}

/// Headers about the connection, and about the length of the body, are ours.
fn is_ours(name: &HeaderName) -> bool {
  [
    header::HOST,
    header::CONTENT_LENGTH,
    header::TRANSFER_ENCODING,
    header::CONNECTION,
    header::UPGRADE,
    header::TE,
  ]
  .contains(name)
}

fn change(headers: &mut HeaderMap, changes: &HeaderChanges) {
  let removed = changes.remove.iter();
  for name in removed.filter_map(|name| name.parse::<HeaderName>().ok()) {
    if !is_ours(&name) {
      headers.remove(name);
    }
  }
  for (name, value, is_added) in &changes.set {
    // A name such as `:path` is no header.
    let (Ok(name), Ok(value)) = (name.parse::<HeaderName>(), HeaderValue::from_bytes(value)) else {
      continue;
    };
    if is_ours(&name) {
      continue;
    }
    if *is_added {
      headers.append(name, value);
    } else {
      headers.insert(name, value);
    }
  }
}

/// Asks a picker about a request with this body, and changes the headers as it says.
///
/// # Errors
/// When it says nothing useful in time.
pub async fn pick(
  post: &dyn Post,
  picker: &Picker,
  parts: &mut Parts,
  path: &PathAndQuery,
  body: Bytes,
) -> Result<Pick, String> {
  // Only the picker says it.
  parts.headers.remove(PICKED);
  match timeout(picker.timeout, ask(post, picker, parts, path, body)).await {
    Ok(result) => result,
    Err(_) => Err("no answer in time".to_owned()),
  }
}

async fn ask(
  post: &dyn Post,
  picker: &Picker,
  parts: &mut Parts,
  path: &PathAndQuery,
  body: Bytes,
) -> Result<Pick, String> {
  let (sender, later) = channel(MOST_WAITING);
  let first = question(parts, path, &body);
  let (mut head, ()) = Request::new(()).into_parts();
  head.method = Method::POST;
  let grpc = HeaderValue::from_static("application/grpc");
  head.headers.insert(header::CONTENT_TYPE, grpc);
  let trailers = HeaderValue::from_static("trailers");
  head.headers.insert(header::TE, trailers);
  let to = PathAndQuery::from_static(PICKER_PATH);
  let came = post.send(Errand {
    pool: &picker.pool,
    head: &head,
    path: &to,
    body: Outbox { first, later }.boxed_unsync(),
    patience: None,
    avoid: &[],
    only: None,
    scores: None,
    is_repeatable: false,
  });
  let answer = came.await?.answer;
  if answer.status() != StatusCode::OK {
    return Err(format!("status {}", answer.status().as_u16()));
  }
  if let Some(why) = grpc_error(answer.headers()) {
    return Err(why);
  }
  let mut answers = answer.into_body();
  let mut hearing = Hearing::new(body.is_empty());
  loop {
    let frame = answers.frame().await;
    let frame = frame.ok_or("it hung up")?.map_err(|why| why.to_string())?;
    if let Some(why) = frame.trailers_ref().and_then(grpc_error) {
      return Err(why);
    }
    let Some(data) = frame.data_ref() else {
      continue;
    };
    match hearing.hear(data)? {
      Verdict::Wait => {}
      Verdict::Refuse { status, body } => {
        let mut response = Response::new(full(body));
        *response.status_mut() = StatusCode::from_u16(status)
          .ok()
          .filter(|status| status.as_u16() >= 200)
          .ok_or("it refuses with a status that isn't one")?;
        return Ok(Pick::Refused(response));
      }
      Verdict::Go => break,
    }
  }
  let servers = hearing.picked();
  if servers.is_empty() {
    return Err("it names no server".to_owned());
  }
  change(&mut parts.headers, &hearing.changes);
  let body = if body.is_empty() {
    body
  } else {
    let body = hearing.into_body();
    parts.headers.remove(header::TRANSFER_ENCODING);
    let length = HeaderValue::from(body.len());
    parts.headers.insert(header::CONTENT_LENGTH, length);
    body
  };
  Ok(Pick::To(Picked {
    servers,
    body,
    talk: Talk { sender, answers },
  }))
}

fn grpc_error(headers: &HeaderMap) -> Option<String> {
  let status = headers.get("grpc-status")?.to_str().unwrap_or("?");
  let text = headers.get("grpc-message");
  let text = text.and_then(|text| text.to_str().ok()).unwrap_or("");
  (status != "0").then(|| format!("gRPC status {status} {text}"))
}

impl Talk {
  /// Tells the picker about the answer of `server`, while it goes to the client.
  #[must_use]
  pub fn tell(self, answer: Response<Body>, server: SocketAddr) -> Response<Body> {
    let (head, body) = answer.into_parts();
    let status = (":status", head.status.as_str().as_bytes());
    let is_all = body.is_end_stream();
    let first = std::iter::once(status).chain(pairs(&head.headers));
    let first = tell_answer(first, is_all, server);
    let Self {
      sender,
      mut answers,
    } = self;
    let sender = sender.try_send(first).ok().map(|()| sender);
    let weak = sender.as_ref().map(Sender::downgrade);
    // What it says about the answer changes nothing, but it has to be read.
    tokio::spawn(async move {
      let drained = async { while let Some(Ok(_)) = answers.frame().await {} };
      let mut drained = std::pin::pin!(drained);
      let over = async {
        while weak
          .as_ref()
          .is_some_and(|sender| sender.strong_count() > 0)
        {
          tokio::time::sleep(FAREWELL).await;
        }
        tokio::time::sleep(FAREWELL).await;
      };
      tokio::select! {
        () = &mut drained => {}
        () = over => {}
      }
    });
    let body = if is_all {
      body
    } else {
      Copied { body, sender }.boxed_unsync()
    };
    Response::from_parts(head, body)
  }
}

/// An answer that the picker gets too.
struct Copied {
  body: Body,
  /// `None` once it is over, or the picker is too slow.
  sender: Option<Sender<Bytes>>,
}

impl Copied {
  fn copy(&mut self, piece: &[u8], is_last: bool) {
    let Some(sender) = &self.sender else {
      return;
    };
    let mut messages = tell_answer_body(piece, is_last).into_iter();
    let is_told = messages.all(|message| sender.try_send(message).is_ok());
    if is_last || !is_told {
      self.sender = None;
    }
  }
}

impl HttpBody for Copied {
  type Data = Bytes;
  type Error = Box<dyn std::error::Error + Send + Sync>;

  fn poll_frame(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
    let this = self.get_mut();
    let frame = ready!(Pin::new(&mut this.body).poll_frame(cx));
    match &frame {
      Some(Ok(frame)) => {
        if let Some(data) = frame.data_ref() {
          // Whoever reads us may stop when nothing more can come.
          this.copy(data, this.body.is_end_stream());
        }
      }
      Some(Err(_)) => this.sender = None,
      None => this.copy(b"", true),
    }
    Poll::Ready(frame)
  }

  fn is_end_stream(&self) -> bool {
    self.body.is_end_stream()
  }

  fn size_hint(&self) -> SizeHint {
    self.body.size_hint()
  }
}
