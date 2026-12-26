use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use h3::client::{RequestStream, SendRequest};
use h3::error::{Code, StreamError};
use h3::ext::Protocol;
use http::{HeaderValue, Method, Request, Response, header};
use http_body::Body as _;
use http_body::{Frame, SizeHint};
use http_body_util::{BodyExt, Empty};
use limentin_tls::is_post_quantum;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, EndpointConfig, IdleTimeout, TokioRuntime, TransportConfig, VarInt};
use quinn_proto::crypto::rustls::HandshakeData;
use rustls::pki_types::ServerName;
use tokio::task::AbortHandle;

use crate::body::{Body, Incoming};
use crate::reply::FOR_HTTP1;
use crate::serve::length;
use crate::session::{MOST_SESSIONS, Session, Sessions, allow_sessions};
use crate::transport::{Both, Opener, Receiver, Sender, Transport};

/// The largest head of an answer, in bytes.
const LARGEST_HEAD: u64 = 256 * 1024;
/// A server needs three streams for itself. Some open one more to test us.
const MOST_SIDE_STREAMS: u32 = 8;
/// What a server may send before the client has taken it, in bytes.
const STREAM_WINDOW: u32 = 1024 * 1024;
const CONNECTION_WINDOW: u32 = 8 * 1024 * 1024;
/// A server that is gone without a goodbye has to be noticed soon, because requests wait for it.
const PING_EVERY: Duration = Duration::from_secs(5);
const GONE_AFTER: u32 = 15_000;
/// Answers such as "103 Early Hints" before the real one.
const MOST_HINTS: usize = 16;

/// How to reach a server.
pub struct Way {
  pub socket: UdpSocket,
  pub address: SocketAddr,
  /// What its certificate has to say.
  pub name: ServerName<'static>,
  pub tls: Arc<rustls::ClientConfig>,
  /// Whether it is for a `WebTransport` session.
  pub webtransport: bool,
}

/// A connection to a server. It ends with the last copy of this.
#[derive(Clone)]
pub struct Peer {
  quic: quinn::Connection,
  requests: SendRequest<Opener, Bytes>,
  /// The server takes no more requests here.
  is_retired: Arc<AtomicBool>,
  sessions: Option<Sessions>,
}

/// What a server said to a new session.
pub enum Opened {
  Session(Response<Body>, Session),
  Refused(Response<Body>),
}

/// Why there is no answer.
#[derive(Debug)]
pub enum CallError {
  /// The request never left.
  Unsent(String),
  /// The server says that it did nothing with it.
  Refused,
  /// The request broke, but the connection didn't. A client can cause that.
  Request(String),
  /// The connection broke.
  Connection(String),
}

impl std::fmt::Display for CallError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Unsent(reason) | Self::Request(reason) | Self::Connection(reason) => {
        f.write_str(reason)
      }
      Self::Refused => f.write_str("the server refused the request"),
    }
  }
}

impl std::error::Error for CallError {}

fn explain(error: &StreamError) -> CallError {
  match error {
    StreamError::RemoteTerminate { code, .. }
      if [Code::H3_REQUEST_REJECTED, Code::H3_VERSION_FALLBACK].contains(code) =>
    {
      CallError::Refused
    }
    StreamError::RemoteTerminate { .. }
    | StreamError::StreamError { .. }
    | StreamError::HeaderTooBig { .. } => CallError::Request(error.to_string()),
    _ => CallError::Connection(error.to_string()),
  }
}

fn transport(webtransport: bool) -> TransportConfig {
  let mut transport = TransportConfig::default();
  transport
    .max_concurrent_bidi_streams(VarInt::from_u32(0))
    .max_concurrent_uni_streams(MOST_SIDE_STREAMS.into())
    .stream_receive_window(STREAM_WINDOW.into())
    .receive_window(CONNECTION_WINDOW.into())
    .keep_alive_interval(Some(PING_EVERY))
    .max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(GONE_AFTER))))
    .datagram_receive_buffer_size(None);
  if webtransport {
    allow_sessions(&mut transport);
  }
  transport
}

impl Peer {
  /// # Errors
  /// Says why there is no connection.
  pub async fn connect(way: Way) -> Result<Self, String> {
    let crypto = QuicClientConfig::try_from(way.tls).map_err(|error| error.to_string())?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport(way.webtransport)));
    let endpoint = quinn::Endpoint::new(
      EndpointConfig::default(),
      None,
      way.socket,
      Arc::new(TokioRuntime),
    );
    let quic = endpoint
      .map_err(|error| error.to_string())?
      .connect_with(config, way.address, &way.name.to_str())
      .map_err(|error| error.to_string())?
      .await
      .map_err(|error| error.to_string())?;
    let sessions = way
      .webtransport
      .then(|| Sessions::new(quic.clone(), MOST_SESSIONS));
    let transport = Transport::to_server(quic.clone(), sessions.clone());
    let (mut driver, requests) = h3::client::builder()
      .max_field_section_size(LARGEST_HEAD)
      .enable_datagram(way.webtransport)
      .send_grease(false)
      .build(transport)
      .await
      .map_err(|error| error.to_string())?;
    let is_retired = Arc::new(AtomicBool::new(false));
    let retired = Arc::clone(&is_retired);
    // It ends with the connection, and that ends with the last sender.
    tokio::spawn(async move {
      std::future::poll_fn(|context| driver.poll_close(context)).await;
      retired.store(true, Ordering::Relaxed);
    });
    Ok(Self {
      quic,
      requests,
      is_retired,
      sessions,
    })
  }

  #[must_use]
  pub fn is_usable(&self) -> bool {
    !self.is_retired.load(Ordering::Relaxed) && self.quic.close_reason().is_none()
  }

  /// Whether a quantum computer can't find its keys.
  #[must_use]
  pub fn is_post_quantum(&self) -> bool {
    let said = self.quic.handshake_data();
    let said = said.and_then(|said| said.downcast::<HandshakeData>().ok());
    said.is_some_and(|said| is_post_quantum(said.negotiated_key_exchange_group))
  }

  /// Sends a request with a whole address. Its body may still be on its way when the answer starts.
  /// `keep` lives as long as the answer.
  ///
  /// # Errors
  /// Says why there is no answer.
  pub async fn send<T: Send + Unpin + 'static>(
    &self,
    request: Request<Body>,
    keep: T,
  ) -> Result<Response<Body>, CallError> {
    let (mut head, body) = request.into_parts();
    let method = head.method.clone();
    for name in &FOR_HTTP1 {
      head.headers.remove(name);
    }
    if head
      .headers
      .get(header::TE)
      .is_some_and(|te| te != "trailers")
    {
      head.headers.remove(header::TE);
    }
    if let Some(length) = http_body::Body::size_hint(&body).exact()
      && length > 0
    {
      let length = HeaderValue::from(length);
      head.headers.entry(header::CONTENT_LENGTH).or_insert(length);
    }
    let (send, mut receive) = self.start(Request::from_parts(head, ())).await?.split();
    let upload = Upload(tokio::spawn(upload(send, body)).abort_handle());
    let (head, ()) = wait_for_answer(&mut receive).await?.into_parts();
    let has_body = method != Method::HEAD && !matches!(head.status.as_u16(), 204 | 304);
    let length = if has_body {
      length(&head.headers)
        .map_err(|_| CallError::Request("its length makes no sense".to_owned()))?
    } else {
      None
    };
    let body = Answer {
      body: Incoming::new(receive, None, length),
      _keep: (keep, upload, self.clone()),
    };
    Ok(Response::from_parts(head, body.boxed_unsync()))
  }
}

async fn wait_for_answer(
  stream: &mut RequestStream<Receiver, Bytes>,
) -> Result<Response<()>, CallError> {
  for _ in 0..=MOST_HINTS {
    let answer = stream.recv_response().await;
    let answer = answer.map_err(|error| explain(&error))?;
    if !answer.status().is_informational() {
      return Ok(answer);
    }
  }
  let text = "the server never comes to its answer".to_owned();
  Err(CallError::Request(text))
}

impl Peer {
  async fn start(&self, head: Request<()>) -> Result<RequestStream<Both, Bytes>, CallError> {
    let sent = self.requests.clone().send_request(head).await;
    sent.map_err(|error| {
      if !matches!(error, StreamError::HeaderTooBig { .. }) {
        self.is_retired.store(true, Ordering::Relaxed);
      }
      CallError::Unsent(error.to_string())
    })
  }

  /// Asks for a `WebTransport` session. The connection has to be made for that.
  ///
  /// # Errors
  /// Says why there is no answer.
  pub async fn open_session(&self, mut head: Request<()>) -> Result<Opened, CallError> {
    let no = || CallError::Unsent("the server has no WebTransport".to_owned());
    let sessions = self.sessions.as_ref().ok_or_else(no)?;
    // It may only be asked once it has said that it knows sessions.
    let settings = sessions.settings().await;
    if !(settings.webtransport && settings.extended_connect) {
      return Err(no());
    }
    *head.method_mut() = Method::CONNECT;
    head.extensions_mut().insert(Protocol::WEB_TRANSPORT);
    let stream = self.start(head).await?;
    let id = stream.id().into_inner();
    let (send, mut receive) = stream.split();
    let (head, ()) = wait_for_answer(&mut receive).await?.into_parts();
    let body = Incoming::new(receive, None, None);
    if !head.status.is_success() {
      let body = Answer {
        body,
        _keep: (send, self.clone()),
      };
      return Ok(Opened::Refused(Response::from_parts(
        head,
        body.boxed_unsync(),
      )));
    }
    let nothing = Empty::new().map_err(|never| match never {}).boxed_unsync();
    let (keep, ours) = std::sync::mpsc::channel::<Upload>();
    let opened = sessions.open(id, body.boxed_unsync(), Box::new((ours, self.clone())));
    let (session, messages) = opened.ok_or_else(no)?;
    let _ = keep.send(Upload(tokio::spawn(upload(send, messages)).abort_handle()));
    Ok(Opened::Session(
      Response::from_parts(head, nothing),
      session,
    ))
  }
}

/// Ends with the answer.
struct Upload(AbortHandle);

impl Drop for Upload {
  fn drop(&mut self) {
    self.0.abort();
  }
}

/// An error here also breaks the answer, and that is where it is noticed.
async fn upload(mut stream: RequestStream<Sender, Bytes>, mut body: Body) {
  // A body that nobody reads can be sent again if this connection turns out to be dead.
  while !body.is_end_stream()
    && let Some(frame) = body.frame().await
  {
    let Ok(frame) = frame else {
      return stream.stop_stream(Code::H3_REQUEST_CANCELLED);
    };
    let sent = match frame.into_data() {
      Ok(data) if data.is_empty() => Ok(()),
      Ok(data) => stream.send_data(data).await,
      Err(frame) => match frame.into_trailers() {
        Ok(trailers) => {
          if stream.send_trailers(trailers).await.is_err() {
            return;
          }
          break;
        }
        Err(_) => Ok(()),
      },
    };
    if sent.is_err() {
      return;
    }
  }
  let _ = stream.finish().await;
}

struct Answer<T> {
  body: Incoming<RequestStream<Receiver, Bytes>>,
  _keep: T,
}

impl<T: Unpin> http_body::Body for Answer<T> {
  type Data = Bytes;
  type Error = crate::body::BoxError;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    context: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
    Pin::new(&mut self.body).poll_frame(context)
  }

  fn is_end_stream(&self) -> bool {
    self.body.is_end_stream()
  }

  fn size_hint(&self) -> SizeHint {
    self.body.size_hint()
  }
}
