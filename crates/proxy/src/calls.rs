//! What clients and media servers say to each other before a call. The gateway learns from it which
//! packets to let in, and writes its own addresses in place of those of the server.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use http::uri::PathAndQuery;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use limentin_base::{Name, QuietLog};
use limentin_calls::{Door, RelayOffer};
use limentin_http::{Direction, full, hold, limit_idle, read_ahead};
use limentin_upstream::Taken;
use limentin_webrtc::{Call, Description, End, Full, Json, Messages, Place, messages};

use crate::exchange::Exchange;
use crate::over::{Keeper, Start};
use crate::reply::{Failure, From, Reply};
use crate::visit::Visit;

/// The longest message, in bytes.
const LONGEST: usize = 1024 * 1024;
/// What leads later requests to the server of their call.
const TOKEN: &str = "limentin-call";

/// Everything that a call needs to know about the request that began it.
pub struct Announcer {
  door: Arc<Door>,
  taken: Arc<Taken>,
  keeper: Box<dyn Fn() -> Keeper + Send + Sync>,
  start: Start,
  quiet: QuietLog,
  /// Those that were announced here, with the origin of their description.
  mine: Mutex<Vec<(Option<String>, u128)>>,
}

impl Announcer {
  pub fn new(visit: &Visit<'_>, pool: &Name, door: Arc<Door>, taken: Arc<Taken>) -> Option<Self> {
    let known = &visit.known;
    let start = Start {
      virtual_server: known.virtual_server.as_ref().map(ToString::to_string),
      pool: pool.to_string(),
      route: known.route.clone(),
      request_id: known.request_id().to_owned(),
      client: known.client,
      port: known.ends.local.port(),
    };
    let snapshot = visit.snapshot;
    let dial = snapshot.pools.get(pool)?.dial().clone();
    let gateway = snapshot.gateway.get().cloned().unwrap_or_default();
    let (held, begin) = (Arc::clone(&taken), start.clone());
    let keeper = move || Keeper {
      gateway: gateway.clone(),
      _taken: Some(Arc::clone(&held)),
      dial: dial.clone(),
      start: begin.clone(),
    };
    Some(Self {
      door,
      taken,
      keeper: Box::new(keeper),
      start,
      quiet: QuietLog::default(),
      mine: Mutex::default(),
    })
  }

  fn announce(&self, said: &Description) -> Result<Arc<Call>, Full> {
    let (calls, server) = (&self.door.calls, self.taken.label().to_owned());
    let home = where_it_is(self.taken.server().address);
    let host = Box::new((self.keeper)());
    let call = calls.announce(server, home, self.start.client, host)?;
    calls.describe(&call, said);
    Ok(call)
  }

  /// A message of the server on its way to the client. `None`: it stays as it is.
  fn to_client(&self, messages: &dyn Messages, text: &str) -> Option<String> {
    let ours = self.door.public();
    let server = where_it_is(self.taken.server().address).ip();
    let place = Place {
      ours: &ours,
      server,
    };
    let changed = messages.to_client(text, place)?;
    let calls = &self.door.calls;
    let mut mine = self.mine.lock().unwrap_or_else(PoisonError::into_inner);
    for said in changed
      .descriptions
      .iter()
      .filter(|said| !said.legs.is_empty())
    {
      let known = calls.of_description(self.taken.label(), said).or_else(|| {
        let mut mine = mine.iter();
        let same = mine.find(|(origin, _)| origin.is_some() && *origin == said.origin);
        same.and_then(|(_, id)| calls.find(*id))
      });
      if let Some(call) = known {
        calls.describe(&call, said);
        continue;
      }
      mine.retain(|(_, id)| calls.find(*id).is_some());
      match self.announce(said) {
        Ok(call) => mine.push((said.origin.clone(), call.id)),
        Err(full) => {
          let (server, client) = (self.taken.label(), self.start.client);
          let text = format!("{server}: no call for {client}: {}", why(full));
          self.quiet.log(&text);
        }
      }
    }
    for (address, name) in changed.addresses {
      let is_better = address.ip() == server;
      // Without a name, it belongs to the call that they last spoke about.
      let last = mine.last().map(|(_, id)| *id);
      let of_name = name.as_deref().and_then(|name| {
        let mut mine = mine.iter();
        mine
          .find(|(_, id)| calls.has_name(*id, name))
          .map(|(_, id)| *id)
      });
      if let Some(id) = of_name.or(last) {
        calls.add_address(id, name.as_deref(), address, is_better);
      }
    }
    Some(changed.text)
  }

  /// A text message of a WebSocket.
  pub fn change(&self, direction: Direction, text: &str) -> Option<String> {
    match direction {
      Direction::ToBackend => Json.to_server(text),
      Direction::ToClient => self.to_client(&Json, text),
    }
  }
}

fn why(full: Full) -> &'static str {
  match full {
    Full::Calls => "there are too many calls",
    Full::Client => "it has too many calls",
  }
}

fn no_room(full: Full) -> Failure {
  let status = match full {
    Full::Calls => StatusCode::SERVICE_UNAVAILABLE,
    Full::Client => StatusCode::TOO_MANY_REQUESTS,
  };
  Failure::new(status, why(full))
}

fn bad(text: &str) -> Failure {
  Failure::new(StatusCode::BAD_GATEWAY, text)
}

fn messages_in(headers: &HeaderMap) -> Option<&'static dyn Messages> {
  let kind = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
  messages(kind)
}

/// A text of which the client or the server gets another version than what was sent.
fn set_length(headers: &mut HeaderMap, text: &str) {
  headers.insert(header::CONTENT_LENGTH, HeaderValue::from(text.len()));
}

/// Takes the token out of a query, and says which call it leads to.
fn take_token(path: &PathAndQuery) -> Option<(u128, PathAndQuery)> {
  let is_token = |part: &&str| part.split_once('=').is_some_and(|(name, _)| name == TOKEN);
  let query = path.query()?;
  let token = query.split('&').find(is_token)?;
  let id = u128::from_str_radix(token.get(TOKEN.len() + 1..)?, 16).ok()?;
  let rest: Vec<&str> = query.split('&').filter(|part| !is_token(part)).collect();
  let path = match &rest[..] {
    [] => path.path().to_owned(),
    rest => format!("{}?{}", path.path(), rest.join("&")),
  };
  Some((id, path.parse().ok()?))
}

fn with_token(location: &str, id: u128) -> String {
  let (location, _) = location.split_once('#').unwrap_or((location, ""));
  let sign = if location.contains('?') { '&' } else { '?' };
  format!("{location}{sign}{TOKEN}={id:032x}")
}

/// Tells a client about the way over TCP, as WHIP and WHEP do.
fn relay_links(offer: &RelayOffer) -> impl Iterator<Item = HeaderValue> {
  let (name, password) = offer.terms.password_for(offer.lifetime);
  offer.urls.iter().filter_map(move |url| {
    let link = format!(
      "<{url}>; rel=\"ice-server\"; username=\"{name}\"; credential=\"{password}\"; \
       credential-type=\"password\""
    );
    HeaderValue::from_str(&link).ok()
  })
}

/// Sends a request that may begin, change or end a call.
pub async fn send(
  visit: &mut Visit<'_>,
  pool: &Name,
  path: &PathAndQuery,
  door: Arc<Door>,
  nobody: Failure,
) -> Result<Reply, Failure> {
  let (id, path) = take_token(path).map_or((None, path.clone()), |(id, path)| (Some(id), path));
  let call = match id {
    None => None,
    Some(id) => {
      let gone = || Failure::new(StatusCode::NOT_FOUND, "this call is over");
      Some(door.calls.find(id).ok_or_else(gone)?)
    }
  };
  visit.way.only = call.as_ref().map(|call| call.home.into());
  if let Some(messages) = messages_in(&visit.parts.headers) {
    if call.is_none() && visit.parts.method == Method::POST {
      door.calls.has_room(visit.known.client).map_err(no_room)?;
    }
    change_request(visit, messages).await?;
  }
  // Otherwise the answer could be packed.
  visit.parts.headers.remove(header::ACCEPT_ENCODING);
  let body = std::mem::replace(&mut visit.body, full(""));
  let gone = || bad("the pool of the call is gone");
  let snapshot = visit.snapshot;
  let exchange = Exchange::new(snapshot, pool, &visit.parts, &path, body, visit.way);
  let (response, taken) = exchange.ok_or_else(gone)?.run(nobody).await?;
  let from = From::of(&taken);
  if let Some(pool) = snapshot.pools.get(pool) {
    pool.learn(&taken, response.headers());
  }
  let set_cookie = taken.set_cookie.clone();
  let taken = Arc::new(taken);
  let idle = visit.way.idle;
  let (mut parts, mut body) = response
    .map(|body| hold(limit_idle(body, idle), Arc::clone(&taken)))
    .into_parts();
  let method = visit.parts.method.clone();
  if let Some(messages) = messages_in(&parts.headers) {
    let text = read_text(&parts.headers, body).await?;
    let announcer = Announcer::new(visit, pool, Arc::clone(&door), Arc::clone(&taken));
    let announcer = announcer.ok_or_else(gone)?;
    let is_answer = parts.status == StatusCode::CREATED && method == Method::POST;
    let changed = if is_answer && call.is_none() {
      let (text, id) = answer_offer(&announcer, messages, &text)?;
      if let Some(id) = id {
        lead_back(&mut parts.headers, id);
        visit.fix_location();
        add_links(&door, &mut parts.headers);
      }
      text
    } else if let Some(call) = &call {
      describe_again(&announcer, call, messages, &text)
    } else {
      announcer.to_client(messages, &text)
    };
    let text = changed.unwrap_or(text);
    set_length(&mut parts.headers, &text);
    body = full(Bytes::from(text));
  } else if method == Method::OPTIONS && parts.status.is_success() {
    add_links(&door, &mut parts.headers);
  }
  if let Some(call) = &call
    && method == Method::DELETE
    && (parts.status.is_success() || parts.status == StatusCode::NOT_FOUND)
  {
    door.calls.end(call.id, End::Closed);
  }
  if let Some(cookie) = set_cookie {
    parts.headers.append(header::SET_COOKIE, cookie);
  }
  let response = http::Response::from_parts(parts, body);
  Ok(Reply::from_backend(response, from))
}

async fn change_request(visit: &mut Visit<'_>, messages: &dyn Messages) -> Result<(), Failure> {
  if visit.parts.headers.contains_key(header::CONTENT_ENCODING) {
    let text = "a message about a call must not be packed";
    return Err(Failure::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, text));
  }
  let Some(sent) = visit.read_ahead(LONGEST).await? else {
    let text = "a message about a call can't be so long";
    return Err(Failure::new(StatusCode::PAYLOAD_TOO_LARGE, text));
  };
  let text = std::str::from_utf8(&sent);
  let text = text.map_err(|_| Failure::bad_request("the message is not text"))?;
  if let Some(changed) = messages.to_server(text) {
    set_length(&mut visit.parts.headers, &changed);
    visit.body = full(Bytes::from(changed));
  }
  Ok(())
}

/// A server that sends something else must not reach the client: its addresses would be in there.
async fn read_text(headers: &HeaderMap, body: limentin_http::Body) -> Result<String, Failure> {
  if headers.contains_key(header::CONTENT_ENCODING) {
    return Err(bad("the answer of the server is packed"));
  }
  let ahead = read_ahead(body, LONGEST).await;
  let ahead = ahead.map_err(|_| bad("the answer of the server broke off"))?;
  let text = ahead
    .whole
    .and_then(|whole| String::from_utf8(whole.into()).ok());
  text.ok_or_else(|| bad("the answer of the server is too long, or not text"))
}

/// The first answer to a client. With WHIP and WHEP, it has to say everything about the call.
fn answer_offer(
  announcer: &Announcer,
  messages: &dyn Messages,
  text: &str,
) -> Result<(Option<String>, Option<u128>), Failure> {
  let changed = announcer.to_client(messages, text);
  let mine = announcer
    .mine
    .lock()
    .unwrap_or_else(PoisonError::into_inner);
  let Some((_, id)) = mine.first() else {
    let client = announcer.start.client;
    if changed.is_none() {
      return Ok((None, None));
    }
    // Somebody else could have taken the last place in the meantime.
    announcer.door.calls.has_room(client).map_err(no_room)?;
    return Err(bad("the answer of the server describes no call"));
  };
  Ok((changed, Some(*id)))
}

fn describe_again(
  announcer: &Announcer,
  call: &Call,
  messages: &dyn Messages,
  text: &str,
) -> Option<String> {
  let ours = announcer.door.public();
  let place = Place {
    ours: &ours,
    server: where_it_is(announcer.taken.server().address).ip(),
  };
  let changed = messages.to_client(text, place)?;
  for said in &changed.descriptions {
    announcer.door.calls.describe(call, said);
  }
  Some(changed.text)
}

/// The config refuses servers without an address here.
fn where_it_is(server: limentin_base::Place) -> SocketAddr {
  let localhost = SocketAddr::from(([127, 0, 0, 1], 0));
  server.ip().unwrap_or(localhost)
}

fn lead_back(headers: &mut HeaderMap, id: u128) {
  let location = headers.get(header::LOCATION);
  let location = location.and_then(|value| value.to_str().ok());
  let new = location.and_then(|location| HeaderValue::from_str(&with_token(location, id)).ok());
  if let Some(new) = new {
    headers.insert(header::LOCATION, new);
  }
}

fn add_links(door: &Door, headers: &mut HeaderMap) {
  const LINK: HeaderName = header::LINK;
  for link in door.relay().iter().flat_map(|offer| relay_links(offer)) {
    headers.append(LINK, link);
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_token_leads_back_to_the_call_and_the_server_never_sees_it() {
    let id = 0xab_u128 << 120 | 5;
    for (location, clean) in [
      ("/call/1", "/call/1"),
      ("/call?a=1", "/call?a=1"),
      ("/c#x", "/c"),
    ] {
      let path: PathAndQuery = with_token(location, id).parse().expect("a path");
      let (found, path) = take_token(&path).expect("a token");
      assert_eq!((found, path.as_str()), (id, clean));
    }
    for none in [
      "/",
      "/?a=1",
      "/?limentin-call",
      "/?limentin-call=x",
      "/?limentin-call=",
    ] {
      assert!(
        take_token(&none.parse().expect("a path")).is_none(),
        "{none}"
      );
    }
  }
}
