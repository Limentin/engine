//! Plain requests for `http://` addresses. They are read and written anew, one by one, and a
//! connection to a server is used again.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::request::Parts;
use http::uri::PathAndQuery;
use http::{HeaderValue, Request, Response, Uri, Version, header};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::client::conn::http1::{SendRequest, handshake};
use hyper_util::rt::TokioIo;
use limentin_forward::{Allowed, Destination, Refusal};
use limentin_http::{Body, join_cookies, limit_idle, remove_connection_headers, slow_down};
use limentin_upstream::Stream;
use tokio::time::{sleep, timeout};

use crate::visit::Visit;
use crate::{Guard, Proxy};

/// Connections that wait for the next request, all together.
const MOST_IDLE: usize = 256;
/// Less than what servers usually wait.
const KEEP: Duration = Duration::from_secs(30);
const VIA: HeaderValue = HeaderValue::from_static("1.1 limentin");

type Sender = SendRequest<Body>;
/// The host counts too: two names at one address may be two servers.
type Key = (String, SocketAddr);
/// Each with the time since when it has no work.
type Waiting = HashMap<Key, Vec<(Sender, Instant)>>;

/// Connections without work.
#[derive(Clone, Default)]
pub struct Idle(Arc<Mutex<Waiting>>);

impl Idle {
  fn lock(&self) -> MutexGuard<'_, Waiting> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner)
  }

  fn take(&self, key: &Key) -> Option<Sender> {
    let mut all = self.lock();
    let waiting = all.get_mut(key)?;
    while let Some((sender, _)) = waiting.pop() {
      if !sender.is_closed() {
        return Some(sender);
      }
    }
    all.remove(key);
    None
  }

  fn put(&self, key: Key, sender: Sender) {
    let mut all = self.lock();
    if all.values().map(Vec::len).sum::<usize>() < MOST_IDLE {
      all.entry(key).or_default().push((sender, Instant::now()));
    }
  }

  fn forget_old(&self) {
    self.lock().retain(|_, waiting| {
      waiting.retain(|(sender, since)| !sender.is_closed() && since.elapsed() < KEEP);
      !waiting.is_empty()
    });
  }

  /// Keeps a connection once its answer is through.
  fn keep(&self, key: Key, mut sender: Sender) {
    let idle = self.clone();
    tokio::spawn(async move {
      if sender.ready().await.is_ok() {
        idle.put(key, sender);
        sleep(KEEP).await;
        idle.forget_old();
      }
    });
  }
}

impl Proxy {
  /// Sends a request where the config lets it go, and brings the answer.
  pub(crate) async fn send(
    &self,
    to: &Destination,
    allowed: &Allowed<'_>,
    visit: &mut Visit,
    parts: Parts,
    body: Body,
  ) -> Result<Response<Body>, Refusal> {
    let next = self.next_for(allowed);
    let authorization = next.and_then(|next| next.authorization.as_deref());
    let request = rewrite(
      parts,
      body,
      to,
      next.is_some(),
      authorization,
      &visit.received,
    );
    let mut request = request.ok_or(Refusal::Malformed)?;
    // Checked for this client, before a connection of another one is used.
    let addresses = match next {
      Some(next) => next.addresses(self).await?,
      None => self.addresses(to, allowed, &visit.caller).await?,
    };
    for address in &addresses {
      let key = (to.to_string(), *address);
      while let Some(mut sender) = self.idle.take(&key) {
        match self.ask(&mut sender, request).await {
          Ok(response) => {
            visit.has_reached(*address);
            self.idle.keep(key, sender);
            return Ok(response);
          }
          // Nothing of it left, because the server had just closed the connection.
          Err((_, Some(unsent))) => request = *unsent,
          Err((why, None)) => return Err(why),
        }
      }
    }
    let (stream, address) = match next {
      Some(next) => self.connect_to_next(next).await?,
      None => self.connect(&addresses).await?,
    };
    visit.has_reached(address);
    let mut sender = start(stream).await?;
    let response = self.ask(&mut sender, request).await;
    let response = response.map_err(|(why, _)| why)?;
    self.idle.keep((to.to_string(), address), sender);
    Ok(response)
  }

  async fn ask(
    &self,
    sender: &mut Sender,
    request: Request<Body>,
  ) -> Result<Response<Body>, (Refusal, Option<Box<Request<Body>>>)> {
    let idle = self.config.idle;
    let answer = timeout(idle, sender.try_send_request(request)).await;
    let answer = answer.map_err(|_| (Refusal::Timeout, None))?;
    let answer =
      answer.map_err(|mut error| (Refusal::Unreachable, error.take_message().map(Box::new)))?;
    let mut answer = answer.map(|body| limit_idle(body, idle));
    remove_connection_headers(answer.headers_mut());
    answer.headers_mut().append(header::VIA, VIA);
    *answer.version_mut() = Version::HTTP_11;
    Ok(answer)
  }
}

async fn start(stream: Stream) -> Result<Sender, Refusal> {
  let started = handshake(TokioIo::new(stream)).await;
  let (sender, connection) = started.map_err(|_| Refusal::Unreachable)?;
  // It ends with the sender, or when the server closes it.
  tokio::spawn(connection);
  Ok(sender)
}

/// The request as the server gets it, or the next proxy, which needs the whole address.
fn rewrite(
  mut parts: Parts,
  body: Body,
  to: &Destination,
  whole: bool,
  authorization: Option<&str>,
  received: &Arc<AtomicU64>,
) -> Option<Request<Body>> {
  remove_connection_headers(&mut parts.headers);
  join_cookies(&mut parts.headers);
  let host = if to.port == 80 {
    let whole = to.to_string();
    whole.strip_suffix(":80").unwrap_or(&whole).to_owned()
  } else {
    to.to_string()
  };
  parts.headers.insert(header::HOST, host.parse().ok()?);
  parts.headers.append(header::VIA, VIA);
  if let Some(value) = authorization {
    let mut value: HeaderValue = value.parse().ok()?;
    value.set_sensitive(true);
    parts.headers.insert(header::PROXY_AUTHORIZATION, value);
  }
  let path = parts.uri.path_and_query().cloned();
  let path = path.unwrap_or_else(|| PathAndQuery::from_static("/"));
  let mut uri = Uri::builder().path_and_query(path);
  if whole {
    uri = uri.scheme("http").authority(host);
  }
  let mut request = Request::builder()
    .method(parts.method)
    .uri(uri.build().ok()?);
  *request.headers_mut()? = parts.headers;
  let body = Counting {
    body,
    count: Arc::clone(received),
  };
  request.body(body.boxed_unsync()).ok()
}

/// Counts what goes through.
struct Counting {
  body: Body,
  count: Arc<AtomicU64>,
}

impl HttpBody for Counting {
  type Data = Bytes;
  type Error = <Body as HttpBody>::Error;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
    let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
    if let Some(Ok(frame)) = &frame
      && let Some(data) = frame.data_ref()
    {
      let length = u64::try_from(data.len()).unwrap_or(0);
      self.count.fetch_add(length, Ordering::Relaxed);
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

/// The answer for the client. The visit ends with its body.
pub fn carry(response: Response<Body>, mut visit: Visit, guard: Guard) -> Response<Body> {
  let passes = std::mem::take(&mut visit.passes);
  visit.status = Some(response.status());
  response.map(|body| {
    let body = slow_down(body, move |bytes| passes.pace(bytes));
    let told = Told {
      over: body.is_end_stream(),
      body,
      visit,
      _guard: guard,
    };
    told.boxed_unsync()
  })
}

struct Told {
  body: Body,
  over: bool,
  visit: Visit,
  _guard: Guard,
}

impl Drop for Told {
  fn drop(&mut self) {
    self.visit.finished = self.over;
  }
}

impl HttpBody for Told {
  type Data = Bytes;
  type Error = <Body as HttpBody>::Error;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
    let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
    if let Some(Ok(frame)) = &frame
      && let Some(data) = frame.data_ref()
    {
      self.visit.sent += u64::try_from(data.len()).unwrap_or(0);
    }
    self.over = frame.is_none() || (matches!(frame, Some(Ok(_))) && self.body.is_end_stream());
    Poll::Ready(frame)
  }

  fn is_end_stream(&self) -> bool {
    self.body.is_end_stream()
  }

  fn size_hint(&self) -> SizeHint {
    self.body.size_hint()
  }
}
