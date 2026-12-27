//! Clients that speak HTTP with the proxy: tunnels with `CONNECT`, tunnels for UDP, and plain
//! requests.

use std::sync::Arc;
use std::time::Duration;

use http::uri::Scheme;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use http::{header, request::Parts};
use hyper::ext::Protocol;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use limentin_access::{Counts, NotGood, Shown};
use limentin_config::ProxySignIn;
use limentin_forward::{Destination, Refusal};
use limentin_http::{Body, full, tunnel};
use limentin_quic::WantsUdp;
use limentin_stream::carry;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;

use crate::visit::Visit;
use crate::{Caller, Guard, House, Leave, Proxy, Rooms};

const PROXY_STATUS: HeaderName = HeaderName::from_static("proxy-status");
/// For the client to get our yes, after which its connection is the tunnel.
const TO_SWITCH: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Eq, PartialEq)]
enum Kind {
  Connect,
  Udp,
  Plain,
  Nothing,
}

/// Whether HTTP/1 asks to leave HTTP for UDP.
fn upgrades_to_udp(headers: &HeaderMap) -> bool {
  let mut values = headers.get_all(header::UPGRADE).iter();
  let is_udp = |value: &HeaderValue| value.as_bytes().eq_ignore_ascii_case(b"connect-udp");
  values.next().is_some_and(is_udp) && values.next().is_none()
}

impl Kind {
  fn of(parts: &Parts) -> Self {
    if parts.method == Method::CONNECT {
      let has_datagrams = parts.extensions.get::<WantsUdp>().is_some();
      return match parts.extensions.get::<Protocol>() {
        _ if has_datagrams => Self::Udp,
        Some(protocol) if protocol.as_str() == "connect-udp" => Self::Udp,
        Some(_) => Self::Nothing,
        None => Self::Connect,
      };
    }
    let is_http1 = parts.version == Version::HTTP_11;
    if is_http1 && parts.method == Method::GET && upgrades_to_udp(&parts.headers) {
      return Self::Udp;
    }
    // Without a scheme, somebody takes us for a web server. With https, we would have to read what
    // has to stay secret.
    if parts.uri.scheme() == Some(&Scheme::HTTP) {
      Self::Plain
    } else {
      Self::Nothing
    }
  }

  fn name(self) -> &'static str {
    match self {
      Self::Connect => "connect",
      Self::Udp => "connect-udp",
      Self::Plain | Self::Nothing => "http",
    }
  }
}

/// Answers one request of a client, whatever version of HTTP it came with. `guard` lasts as long as
/// what the request starts, and that ends when `leave` is ready.
pub async fn answer(
  proxy: &Arc<Proxy>,
  house: Arc<dyn House>,
  caller: Caller,
  mut request: Request<Body>,
  guard: Guard,
  leave: Leave,
) -> Response<Body> {
  let upgrade = hyper::upgrade::on(&mut request);
  let (parts, body) = request.into_parts();
  let kind = Kind::of(&parts);
  let rooms = house.rooms();
  let mut visit = Visit::new(proxy, house, caller, kind.name());
  let Some(rooms) = rooms else {
    return refuse(proxy, &mut visit, Refusal::TooMany);
  };
  let allowed = async {
    visit.enter(proxy)?;
    visit.user = who(&proxy.config.sign_in, &*rooms, &visit.caller, &parts).await?;
    let to = match kind {
      Kind::Connect => {
        let authority = parts
          .uri
          .authority()
          .filter(|_| parts.uri.scheme().is_none());
        authority.and_then(|authority| Destination::read_authority(authority.as_str()))
      }
      Kind::Udp => limentin_forward::read_udp_path(parts.uri.path()),
      Kind::Plain => read_plain(&parts),
      Kind::Nothing => None,
    };
    let to = to.ok_or(Refusal::Malformed)?;
    let allowed = visit.decide(&*rooms, proxy, to.clone(), kind == Kind::Udp)?;
    Ok((to, allowed))
  };
  let (to, allowed) = match allowed.await {
    Ok(decided) => decided,
    Err(why) => return refuse(proxy, &mut visit, why),
  };
  let client = Client {
    version: parts.version,
    upgrade,
  };
  match kind {
    Kind::Plain => {
      let sent = proxy.send(&to, &allowed, &mut visit, parts, body).await;
      match sent {
        Ok(response) => crate::plain::carry(response, visit, guard),
        Err(why) => refuse(proxy, &mut visit, why),
      }
    }
    Kind::Udp => {
      let datagrams = parts.extensions.get::<WantsUdp>().and_then(WantsUdp::take);
      let opened = proxy.open_udp(&to, &allowed, &visit.caller).await;
      let (socket, address) = match opened {
        Ok(opened) => opened,
        Err(why) => return refuse(proxy, &mut visit, why),
      };
      visit.has_reached(address);
      let idle = proxy.config.udp_idle;
      client.accept(body, true, move |stream| async move {
        crate::udp::carry(stream, datagrams, socket, visit, idle, leave).await;
        drop(guard);
      })
    }
    Kind::Connect | Kind::Nothing => {
      let reached = proxy.reach(&to, &allowed, &visit.caller).await;
      let (server, address) = match reached {
        Ok(reached) => reached,
        Err(why) => return refuse(proxy, &mut visit, why),
      };
      visit.has_reached(address);
      let idle = proxy.config.idle;
      client.accept(body, false, move |stream| async move {
        carry_bytes(stream, server, visit, idle, leave).await;
        drop(guard);
      })
    }
  }
}

/// Carries what goes through a tunnel until it ends.
pub async fn carry_bytes<C, S>(client: C, server: S, mut visit: Visit, idle: Duration, leave: Leave)
where
  C: AsyncRead + AsyncWrite + Unpin,
  S: AsyncRead + AsyncWrite + Unpin,
{
  let passes = std::mem::take(&mut visit.passes);
  let pace = |bytes| passes.pace(bytes);
  let carried = carry(client, server, idle, pace, leave).await;
  visit.was_carried(&carried);
}

struct Client {
  version: Version,
  upgrade: OnUpgrade,
}

/// What a tunnel needs of its client, whatever carries it.
pub trait Both: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Both for T {}

impl Client {
  /// Says yes, and starts `carry` with what then comes from the client.
  fn accept<F>(
    self,
    body: Body,
    udp: bool,
    carry: impl FnOnce(Box<dyn Both>) -> F + Send + 'static,
  ) -> Response<Body>
  where
    F: Future<Output = ()> + Send + 'static,
  {
    let mut response = if matches!(self.version, Version::HTTP_2 | Version::HTTP_3) {
      let (stream, answer) = tunnel(body);
      tokio::spawn(carry(Box::new(stream)));
      Response::new(answer)
    } else {
      let upgrade = self.upgrade;
      tokio::spawn(async move {
        if let Ok(Ok(stream)) = timeout(TO_SWITCH, upgrade).await {
          carry(Box::new(TokioIo::new(stream))).await;
        }
      });
      Response::new(full(""))
    };
    if udp {
      let headers = response.headers_mut();
      let capsules = HeaderName::from_static("capsule-protocol");
      headers.insert(capsules, HeaderValue::from_static("?1"));
      if self.version == Version::HTTP_11 {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("connect-udp"));
        *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
      }
    }
    response
  }
}

/// Whom a plain request is for.
fn read_plain(parts: &Parts) -> Option<Destination> {
  let authority = parts.uri.authority()?;
  // It refuses what two servers could read in two ways, also a second name in `Host`.
  let mut strict = Request::new(()).into_parts().0;
  strict.method = parts.method.clone();
  strict.uri = parts.uri.clone();
  strict.headers = parts.headers.clone();
  // Not every client writes the port in both places, and the address counts (RFC 9112, 3.2.2).
  strict.headers.remove(header::HOST);
  limentin_request::read(&strict).ok()?;
  let port = match authority.port() {
    Some(port) => port.as_u16(),
    None => 80,
  };
  Destination::read(authority.host(), port)
}

/// Who the client is. Without a need to sign in, that stays open.
async fn who(
  sign_in: &ProxySignIn,
  rooms: &dyn Rooms,
  caller: &Caller,
  parts: &Parts,
) -> Result<Option<String>, Refusal> {
  if !sign_in.is_needed() {
    return Ok(None);
  }
  let identity = caller.tls.as_ref().and_then(|tls| tls.identity.as_ref());
  if let Some(identity) = identity.filter(|_| sign_in.certificates) {
    return Ok(Some(identity.subject.clone()));
  }
  let mut sent = parts.headers.get_all(header::PROXY_AUTHORIZATION).iter();
  let sent = sent.next().filter(|_| sent.next().is_none());
  let sent = sent.and_then(|sent| sent.to_str().ok());
  let sent = sent.ok_or(Refusal::SignIn)?;
  if let Some(user) = check_password(sign_in, rooms, sent).await {
    return Ok(Some(user));
  }
  let (scheme, token) = sent.split_once(' ').ok_or(Refusal::SignIn)?;
  let tokens = sign_in.tokens.as_ref();
  let tokens = tokens.and_then(|name| rooms.access().tokens.get(name));
  let Some(tokens) = tokens.filter(|_| scheme.eq_ignore_ascii_case("bearer")) else {
    return Err(Refusal::SignIn);
  };
  let shown = Shown {
    proof: None,
    certificate: None,
    method: parts.method.as_str(),
    address: "",
  };
  match tokens.it.check(token.trim(), &shown).await {
    Ok(good) => {
      Counts::add(&tokens.counts.good);
      Ok(good.user)
    }
    Err(NotGood::Unable(_)) => {
      Counts::add(&tokens.counts.unable);
      Err(Refusal::NoSignIn)
    }
    Err(NotGood::Refused(_)) => {
      Counts::add(&tokens.counts.refused);
      Err(Refusal::SignIn)
    }
  }
}

/// `sent` is the value of a header. The name, if the password is right.
pub async fn check_password(
  sign_in: &ProxySignIn,
  rooms: &dyn Rooms,
  sent: &str,
) -> Option<String> {
  let passwords = rooms.passwords(sign_in.passwords.as_ref()?)?;
  passwords.check(sent).await
}

/// Says no, and why (RFC 9209).
fn refuse(proxy: &Proxy, visit: &mut Visit, why: Refusal) -> Response<Body> {
  visit.is_refused(why);
  let mut response = Response::new(full(format!("{why}\n")));
  let headers = response.headers_mut();
  let text = HeaderValue::from_static("text/plain; charset=utf-8");
  headers.insert(header::CONTENT_TYPE, text);
  let status = format!("limentin; error={}", why.proxy_status());
  if let Ok(status) = HeaderValue::from_str(&status) {
    headers.insert(PROXY_STATUS, status);
  }
  let mut status = why.status();
  if why == Refusal::SignIn {
    let sign_in = &proxy.config.sign_in;
    let name = &proxy.config.name;
    let ways = [
      sign_in.passwords.as_ref().map(|_| "Basic"),
      sign_in.tokens.as_ref().map(|_| "Bearer"),
    ];
    for way in ways.into_iter().flatten() {
      if let Ok(way) = HeaderValue::from_str(&format!("{way} realm=\"{name}\"")) {
        headers.append(header::PROXY_AUTHENTICATE, way);
      }
    }
    if !headers.contains_key(header::PROXY_AUTHENTICATE) {
      // Only a certificate helps, and that comes before HTTP.
      status = StatusCode::FORBIDDEN;
    }
  }
  *response.status_mut() = status;
  response
}
