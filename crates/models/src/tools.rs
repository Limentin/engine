//! Messages of programs to servers with tools, in the Model Context Protocol.

use limentin_base::Place;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http::request::Parts;
use http::{HeaderName, HeaderValue, Method, Response, StatusCode, header};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use limentin_ai::{Call, Kinds, Refusal, ToolList, Tools, call_of, refuse_call};
use limentin_config::Mcp;
use limentin_expression::Facts;
use limentin_http::{Body, full};
use limentin_upstream::Pool;

use crate::plan::{answer, is_for};
use crate::status::McpStatus;
use crate::{Errand, Post, Reply};

const SESSION: HeaderName = HeaderName::from_static("mcp-session-id");

/// One `[[mcp]]` of the config.
pub struct Tooling {
  pub config: Mcp,
  counts: Arc<Counts>,
}

#[derive(Default)]
struct Counts {
  messages: AtomicU64,
  refused: AtomicU64,
}

/// One message on its way.
pub struct ToolVisit {
  pub call: Call,
  tools: Option<Tools>,
  only: Option<Place>,
  body: Bytes,
}

fn say(refusal: Refusal) -> Response<Body> {
  let status = StatusCode::from_u16(refusal.status).unwrap_or(StatusCode::BAD_REQUEST);
  answer(status, refusal.body)
}

impl ToolVisit {
  /// Sends the message, and makes sure that the client comes back to the same server and hears
  /// only of its own tools.
  ///
  /// # Errors
  /// When nobody answers.
  pub async fn run(
    self,
    config: &Mcp,
    head: &Parts,
    path: &http::uri::PathAndQuery,
    post: &dyn Post,
  ) -> Result<Reply, String> {
    let came = post.send(Errand {
      pool: &config.pool,
      head,
      path,
      body: full(self.body),
      patience: None,
      avoid: &[],
      only: self.only,
      scores: None,
      // A tool may do something, and must not do it twice.
      is_repeatable: false,
    });
    let came = came.await?;
    let (mut head, body) = came.answer.into_parts();
    if let Some(session) = head.headers.get(SESSION).and_then(|id| id.to_str().ok()) {
      let own = HeaderValue::from_str(&format!("{}.{session}", came.place.token));
      if let Ok(own) = own {
        head.headers.insert(SESSION, own);
      }
    }
    let kind = head.headers.get(header::CONTENT_TYPE);
    let kind = kind.map(HeaderValue::as_bytes).unwrap_or_default();
    let kind = if kind.starts_with(b"text/event-stream") {
      Kinds::Events
    } else {
      Kinds::Json
    };
    // A stream that somebody opens again can have older answers in it.
    let is_list = self.call.method == "tools/list" || self.call.method.is_empty();
    let body = match self.tools.filter(|_| is_list && head.status.is_success()) {
      None => body,
      Some(tools) => {
        head.headers.remove(header::CONTENT_LENGTH);
        let list = ToolList::new(tools, kind);
        let body = Filtered {
          body: Some(body),
          list,
        };
        body.boxed_unsync()
      }
    };
    Ok(Reply {
      response: Response::from_parts(head, body),
      place: Some(came.place),
    })
  }
}

impl Tooling {
  pub(crate) fn new(config: Mcp, before: Option<&Self>) -> Self {
    let counts = before.map(|before| Arc::clone(&before.counts));
    Self {
      config,
      counts: counts.unwrap_or_default(),
    }
  }

  /// Reads a message, and takes out of its head what is only between the client and us.
  ///
  /// # Errors
  /// With the answer, if the server must not see it.
  pub fn read(
    &self,
    head: &mut Parts,
    body: Bytes,
    pool: &Pool,
    facts: &impl Facts,
  ) -> Result<ToolVisit, Response<Body>> {
    self.counts.messages.fetch_add(1, Ordering::Relaxed);
    let text = |name: &str| {
      let mut values = head.headers.get_all(name).iter();
      // Two of them are two opinions.
      let first = values.next().map(|value| value.to_str().unwrap_or(""));
      if values.next().is_some() {
        Some("")
      } else {
        first
      }
    };
    let call = if head.method == Method::POST {
      if head.headers.contains_key(header::CONTENT_ENCODING) {
        return Err(answer(StatusCode::UNSUPPORTED_MEDIA_TYPE, Bytes::new()));
      }
      call_of(&body, text("mcp-method"), text("mcp-name")).map_err(say)?
    } else {
      Call::default()
    };
    let mut tools = None;
    if !self.config.tools.is_empty() {
      let mut groups = self.config.tools.iter();
      let group = groups.find(|group| is_for(group.when.as_ref(), facts));
      // Whoever is in no group has no tools.
      tools = Some(group.map_or_else(Tools::default, |group| Tools {
        allow: group.allow.clone(),
        deny: group.deny.clone(),
      }));
    }
    if let Some(tools) = &tools {
      let is_good = |name: &String| tools.permit(name);
      if call.method == "tools/call" && !call.name.as_ref().is_some_and(is_good) {
        self.counts.refused.fetch_add(1, Ordering::Relaxed);
        return Err(say(refuse_call(&call)));
      }
      // The list has to be readable.
      head.headers.remove(header::ACCEPT_ENCODING);
    }
    let mut only = None;
    if let Some(session) = head.headers.get(SESSION) {
      let session = session.to_str().unwrap_or("");
      let found = session.split_once('.');
      let found =
        found.and_then(|(token, id)| Some((pool.find(token)?, HeaderValue::from_str(id).ok()?)));
      let Some((server, id)) = found else {
        // This status makes a client begin a new one.
        return Err(answer(StatusCode::NOT_FOUND, "the session is gone"));
      };
      head.headers.insert(SESSION, id);
      only = Some(server);
    }
    if !body.is_empty() {
      let length = HeaderValue::from(body.len());
      head.headers.insert(header::CONTENT_LENGTH, length);
      head.headers.remove(header::TRANSFER_ENCODING);
    }
    Ok(ToolVisit {
      call,
      tools,
      only,
      body,
    })
  }

  pub(crate) fn status(&self) -> McpStatus {
    McpStatus {
      name: self.config.name.to_string(),
      messages: self.counts.messages.load(Ordering::Relaxed),
      refused_calls: self.counts.refused.load(Ordering::Relaxed),
    }
  }
}

/// A list of tools on its way to somebody who may not use all of them.
struct Filtered {
  body: Option<Body>,
  list: ToolList,
}

impl HttpBody for Filtered {
  type Data = Bytes;
  type Error = Box<dyn std::error::Error + Send + Sync>;

  fn poll_frame(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
    let this = self.get_mut();
    loop {
      let Some(body) = &mut this.body else {
        return Poll::Ready(None);
      };
      let ready = match ready!(Pin::new(body).poll_frame(cx)) {
        Some(Ok(frame)) => match frame.data_ref() {
          Some(data) => this.list.add(data),
          None => continue,
        },
        Some(Err(error)) => {
          this.body = None;
          return Poll::Ready(Some(Err(error)));
        }
        None => {
          this.body = None;
          Ok(this.list.end())
        }
      };
      match ready {
        Ok(ready) if ready.is_empty() => {}
        Ok(ready) => return Poll::Ready(Some(Ok(Frame::data(ready)))),
        Err(why) => {
          this.body = None;
          return Poll::Ready(Some(Err(why.into())));
        }
      }
    }
  }
}
