use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use h3::error::Code;
use h3::ext::Protocol;
use h3::server::{RequestResolver, RequestStream};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};

use crate::body::{Body, Incoming, Source};
use crate::connection::Connection;
use crate::endpoint::DatagramsFor;
use crate::reply;
use crate::session::{MOST_SESSIONS, MOST_TUNNELS, Offer, Sessions, WantsUdp};
use crate::transport::{Desk, Fresh, Sender, Transport};

/// The largest head of a request, in bytes.
const LARGEST_HEAD: u64 = 64 * 1024;
/// Requests that may still be on their way when we say goodbye.
const ON_THEIR_WAY: u64 = 128;
/// Tells backends that somebody may be repeating the request (RFC 8470).
const EARLY_DATA: HeaderName = HeaderName::from_static("early-data");
const PRIORITY: HeaderName = HeaderName::from_static("priority");

/// How long to wait for a client.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
  /// For the head of a request.
  pub head: Duration,
  /// While nothing happens.
  pub idle: Duration,
}

/// In the extensions of a request that came with the first packet of its client.
#[derive(Clone, Copy, Debug)]
pub struct Early;

/// Where a connection is on its way to the end.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Stage {
  Open,
  /// The client knows that it is over, but not since long enough.
  Goodbye(Instant),
  /// Nothing new comes.
  Closed,
}

enum Event<R> {
  Request(R),
  Done,
  Over,
  Leave,
  Look,
}

impl Connection {
  /// Answers the requests of a client until it goes, does nothing for a long time, or `leave` is
  /// ready. Then the open requests still finish.
  pub async fn serve<H, F>(&self, limits: Limits, leave: impl Future<Output = ()>, answer: H)
  where
    H: Fn(Request<Body>) -> F + Send + Sync + 'static,
    F: Future<Output = Response<Body>> + Send + 'static,
  {
    let desk = Desk::default();
    let has_datagrams = self.datagrams != DatagramsFor::Nothing;
    let most = if self.datagrams == DatagramsFor::Tunnels {
      MOST_TUNNELS
    } else {
      MOST_SESSIONS
    };
    let sessions = has_datagrams.then(|| Sessions::new(self.quic.clone(), most));
    let transport = Transport::new(
      self.quic.clone(),
      desk.clone(),
      sessions.clone(),
      self.datagrams == DatagramsFor::Sessions,
    );
    let mut builder = h3::server::builder();
    builder
      .max_field_section_size(LARGEST_HEAD)
      .enable_extended_connect(true)
      .enable_datagram(has_datagrams)
      .send_grease(false);
    let Ok(mut http) = builder.build::<_, Bytes>(transport).await else {
      return;
    };
    let answer = Arc::new(answer);
    let mut leave = pin!(leave);
    let mut requests = JoinSet::new();
    let mut stage = Stage::Open;
    let mut last_work = Instant::now();
    while stage != Stage::Closed || !requests.is_empty() {
      let look = match stage {
        Stage::Goodbye(until) => until,
        _ => last_work + limits.idle,
      };
      let event = tokio::select! {
        next = http.accept() => match next {
          Ok(Some(request)) => Event::Request(request),
          _ => Event::Over,
        },
        Some(_) = requests.join_next(), if !requests.is_empty() => Event::Done,
        () = leave.as_mut(), if stage == Stage::Open => Event::Leave,
        () = sleep_until(look), if stage != Stage::Closed => Event::Look,
      };
      match event {
        Event::Request(resolver) => {
          last_work = Instant::now();
          let Some(fresh) = desk.take() else { continue };
          let one = One {
            limits,
            connection: self.clone(),
            sessions: sessions.clone(),
            answer: Arc::clone(&answer),
          };
          requests.spawn(one.run(resolver, fresh));
          continue;
        }
        Event::Done => {
          last_work = Instant::now();
          continue;
        }
        Event::Over => break,
        Event::Look if stage == Stage::Open && !requests.is_empty() => {
          last_work = Instant::now();
          continue;
        }
        Event::Look | Event::Leave => {}
      }
      // Two goodbyes (RFC 9114, section 5.2): the first one still lets in what the client sent
      // before it heard of it. The library counts from the last request that it takes, but it says
      // the first one that it doesn't.
      let more = if stage == Stage::Open {
        let round_trip = self.quic.rtt().max(Duration::from_millis(25));
        stage = Stage::Goodbye(Instant::now() + round_trip.min(Duration::from_secs(1)) * 2);
        ON_THEIR_WAY
      } else {
        stage = Stage::Closed;
        1
      };
      desk.close_after(more);
      let more = usize::try_from(more).unwrap_or(usize::MAX);
      if !matches!(timeout(limits.idle, http.shutdown(more)).await, Ok(Ok(()))) {
        break;
      }
    }
  }
}

/// In the extensions of a request that starts a WebSocket (RFC 9220). Its frames are in the bodies.
#[derive(Clone, Copy, Debug)]
pub struct WantsWebSocket;

/// What it takes to answer one request.
struct One<H> {
  limits: Limits,
  connection: Connection,
  sessions: Option<Sessions>,
  answer: Arc<H>,
}

impl<H, F> One<H>
where
  H: Fn(Request<Body>) -> F + Send + Sync + 'static,
  F: Future<Output = Response<Body>> + Send + 'static,
{
  async fn run(self, resolver: RequestResolver<Transport, Bytes>, fresh: Fresh) {
    let Fresh {
      line,
      mut stopped,
      is_early,
      id,
    } = fresh;
    let resolved = timeout(self.limits.head, resolver.resolve_request()).await;
    let Ok(Ok((mut request, mut stream))) = resolved else {
      return;
    };
    line.has_to_finish();
    line.refill();
    let protocol = request.extensions_mut().remove::<Protocol>();
    let length = match check(&request, protocol, self.connection.datagrams) {
      Ok(length) => length,
      Err(Malformed) => {
        stream.stop_sending(Code::H3_MESSAGE_ERROR);
        stream.stop_stream(Code::H3_MESSAGE_ERROR);
        return;
      }
    };
    if let Some(wanted) = request.headers().get(PRIORITY).and_then(urgency) {
      line.prefer(wanted);
    }
    let is_safe = request.method().is_safe();
    if is_early {
      if is_safe {
        let early = HeaderValue::from_static("1");
        request.headers_mut().insert(EARLY_DATA, early);
        request.extensions_mut().insert(Early);
      } else if !self.connection.is_confirmed().await {
        return;
      }
    }
    if expects_go_ahead(request.headers()) {
      let mut go_ahead = Response::new(());
      *go_ahead.status_mut() = StatusCode::CONTINUE;
      let sent = timeout(self.limits.idle, stream.send_response(go_ahead)).await;
      if !matches!(sent, Ok(Ok(()))) {
        return;
      }
    }
    let (mut send, receive) = stream.split();
    let mut body = Incoming::new(receive, Some(line), length);
    if length.is_none() && !starts_well(&mut body, is_safe, self.limits.head).await {
      return reset(&mut send);
    }
    let method = request.method().clone();
    let mut request = request.map(|()| body.boxed_unsync());
    if protocol == Some(Protocol::WEBSOCKET) {
      request.extensions_mut().insert(WantsWebSocket);
    }
    if protocol == Some(Protocol::WEB_TRANSPORT)
      && let Some(sessions) = &self.sessions
    {
      let messages = std::mem::replace(request.body_mut(), nothing());
      let Some((session, messages)) = sessions.open(id, messages, Box::new(())) else {
        // The client may try again on another connection.
        return send.stop_stream(Code::H3_REQUEST_REJECTED);
      };
      let offer = Offer::new(session, messages);
      request.extensions_mut().insert(offer);
    }
    if protocol == Some(Protocol::CONNECT_UDP)
      && let Some(sessions) = &self.sessions
    {
      let Some((session, _)) = sessions.open(id, nothing(), Box::new(())) else {
        return send.stop_stream(Code::H3_REQUEST_REJECTED);
      };
      request.extensions_mut().insert(WantsUdp::new(session));
    }
    let work = async {
      let response = (self.answer)(request).await;
      reply::send(&mut send, response, &method, self.limits.idle).await
    };
    let sent = tokio::select! {
      sent = work => sent.is_ok(),
      // The client doesn't want it any more.
      _ = &mut stopped => false,
    };
    if sent {
      // Closing the connection would take back what the client doesn't have yet.
      let _ = timeout(self.limits.idle, stopped).await;
    }
  }
}

fn nothing() -> Body {
  Empty::new().map_err(|never| match never {}).boxed_unsync()
}

fn reset(stream: &mut RequestStream<Sender, Bytes>) {
  stream.stop_stream(Code::H3_MESSAGE_ERROR);
}

/// Finds out whether a request without a length has a body. For `GET` and the like it waits: they
/// have none, but the packet that says so may come later.
async fn starts_well(body: &mut Incoming<impl Source>, is_safe: bool, limit: Duration) -> bool {
  let start = poll_fn(|context| match body.poll_start(context) {
    Poll::Pending if !is_safe => Poll::Ready(Ok(())),
    other => other,
  });
  matches!(timeout(limit, start).await, Ok(Ok(())))
}

/// A request that breaks the rules of HTTP/3.
#[derive(Debug, Eq, PartialEq)]
pub struct Malformed;

/// Checks what the library doesn't (RFC 9114, sections 4.2 and 4.3), and returns the length of the
/// body if the client said it.
fn check(
  request: &Request<()>,
  protocol: Option<Protocol>,
  datagrams: DatagramsFor,
) -> Result<Option<u64>, Malformed> {
  let (uri, headers) = (request.uri(), request.headers());
  let is_known = match protocol {
    Some(Protocol::WEBSOCKET) => true,
    Some(Protocol::WEB_TRANSPORT) => datagrams == DatagramsFor::Sessions,
    Some(Protocol::CONNECT_UDP) => datagrams == DatagramsFor::Tunnels,
    _ => false,
  };
  let opens = is_known && request.method() == Method::CONNECT;
  let is_whole = if request.method() == Method::CONNECT && !opens {
    uri.scheme().is_none() && uri.path_and_query().is_none()
  } else {
    uri.scheme().is_some() && uri.path_and_query().is_some()
  };
  // Nobody was told that they may use other protocols.
  let is_plain = protocol.is_none() || opens;
  let forbidden = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::TRANSFER_ENCODING,
    header::UPGRADE,
  ];
  let is_clean = forbidden.iter().all(|name| !headers.contains_key(name))
    && headers
      .get_all(header::TE)
      .iter()
      .all(|te| te == "trailers");
  if !(is_whole && is_plain && is_clean) {
    return Err(Malformed);
  }
  length(headers)
}

pub fn length(headers: &HeaderMap) -> Result<Option<u64>, Malformed> {
  let mut all = headers.get_all(header::CONTENT_LENGTH).iter();
  let Some(first) = all.next() else {
    return Ok(None);
  };
  let digits = first.to_str().map_err(|_| Malformed)?;
  if all.any(|other| other != first) || !digits.bytes().all(|digit| digit.is_ascii_digit()) {
    return Err(Malformed);
  }
  digits.parse().map(Some).map_err(|_| Malformed)
}

fn expects_go_ahead(headers: &HeaderMap) -> bool {
  headers
    .get(header::EXPECT)
    .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"100-continue"))
}

/// The urgency of a request (RFC 9218) from 0 to 7, turned around: the QUIC library sends the
/// highest number first.
fn urgency(value: &HeaderValue) -> Option<i32> {
  const USUAL: i32 = 3;
  let mut fields = value.to_str().ok()?.split(',').map(str::trim);
  let urgency = fields.find_map(|field| field.strip_prefix("u="))?;
  let urgency: i32 = urgency.parse().ok()?;
  (0..=7).contains(&urgency).then_some(USUAL - urgency)
}

#[cfg(test)]
mod tests {
  use super::*;

  const NOTHING: DatagramsFor = DatagramsFor::Nothing;

  fn request(method: Method, uri: &str, headers: &[(&str, &str)]) -> Request<()> {
    let mut request = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
      request = request.header(*name, *value);
    }
    request.body(()).expect("a request")
  }

  fn get(headers: &[(&str, &str)]) -> Result<Option<u64>, Malformed> {
    check(
      &request(Method::GET, "https://a.com/", headers),
      None,
      NOTHING,
    )
  }

  #[test]
  fn headers_of_a_connection_are_refused() {
    assert_eq!(get(&[("te", "trailers")]), Ok(None));
    for header in [
      ("connection", "close"),
      ("keep-alive", "1"),
      ("proxy-connection", "close"),
      ("transfer-encoding", "chunked"),
      ("upgrade", "websocket"),
      ("te", "gzip"),
    ] {
      assert_eq!(get(&[header]), Err(Malformed), "{header:?}");
    }
  }

  #[test]
  fn a_length_is_one_number() {
    assert_eq!(get(&[("content-length", "12")]), Ok(Some(12)));
    let twice = [("content-length", "12"), ("content-length", "12")];
    assert_eq!(get(&twice), Ok(Some(12)));
    let two = [("content-length", "12"), ("content-length", "13")];
    assert_eq!(get(&two), Err(Malformed));
    for wrong in ["+1", "", "1, 1", "99999999999999999999"] {
      assert_eq!(get(&[("content-length", wrong)]), Err(Malformed), "{wrong}");
    }
  }

  #[test]
  fn only_connect_comes_without_a_path() {
    let check = |method, uri| check(&request(method, uri, &[]), None, NOTHING);
    assert_eq!(check(Method::GET, "a.com:1"), Err(Malformed));
    assert_eq!(check(Method::CONNECT, "a.com:1"), Ok(None));
    assert_eq!(check(Method::CONNECT, "https://a.com/"), Err(Malformed));
  }

  #[test]
  fn a_session_needs_permission_and_a_path() {
    let check = |method, uri, protocol, allowed| {
      super::check(&request(method, uri, &[]), Some(protocol), allowed)
    };
    use DatagramsFor::{Sessions, Tunnels};
    let (whole, webtransport) = ("https://a.com/", Protocol::WEB_TRANSPORT);
    assert_eq!(
      check(Method::CONNECT, whole, webtransport, Sessions),
      Ok(None)
    );
    for wrong in [
      check(Method::CONNECT, whole, webtransport, NOTHING),
      check(Method::CONNECT, whole, webtransport, Tunnels),
      check(Method::CONNECT, "a.com:1", webtransport, Sessions),
      check(Method::GET, whole, webtransport, Sessions),
      check(Method::CONNECT, whole, Protocol::CONNECT_UDP, Sessions),
    ] {
      assert_eq!(wrong, Err(Malformed));
    }
    let udp = Protocol::CONNECT_UDP;
    assert_eq!(check(Method::CONNECT, whole, udp, Tunnels), Ok(None));
  }

  #[test]
  fn urgent_requests_get_a_higher_number() {
    let urgency = |text| urgency(&HeaderValue::from_static(text));
    assert_eq!(urgency("u=0"), Some(3));
    assert_eq!(urgency("i, u=7"), Some(-4));
    for text in ["i", "u=8", "u=-1", "u=x"] {
      assert_eq!(urgency(text), None, "{text}");
    }
  }
}
