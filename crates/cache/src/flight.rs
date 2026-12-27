//! One request to the server for all clients who want the same.

use std::collections::HashMap;
use std::collections::hash_map::Entry as Slot;
use std::ops::Range;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use bytes::BytesMut;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use http_body_util::BodyExt;
use limentin_request::read_content_range;
use tokio::sync::{oneshot, watch};

use crate::fetch::{
  Body, Fetched, How, Source, add_conditions, add_date, is_error, renew, tags, without_conditions,
};
use crate::freshness::{Case, State, judge, may_be_personal};
use crate::kept::{Kept, Reader};
use crate::store::{Entry, Key, Vary, fits, vary, vary_for};
use crate::{Cache, Request, length};

/// The longest answer in bytes that a client gets instead of a part of it.
const MOST_INSTEAD: u64 = 256 * 1024;

/// What one client gets of a flight.
pub enum Got<S: Source> {
  /// The reader keeps the start of the body until the client reads it itself.
  Entry(Arc<Entry>, How, Option<Reader>),
  Passed(Fetched<S::More>),
  Yourself,
  Trouble(S::Trouble),
}

/// What all get who wait.
#[derive(Clone)]
enum Landed<T> {
  Entry(Arc<Entry>, How),
  Yourself,
  Trouble(T),
}

type Waiting<T> = watch::Receiver<Option<Landed<T>>>;

/// Those that are on their way.
pub struct Flights<T>(Arc<Mutex<HashMap<Key, Waiting<T>>>>);

impl<T> Default for Flights<T> {
  fn default() -> Self {
    Self(Arc::default())
  }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

enum Boarding<T: Clone + Send + Sync + 'static> {
  Lead(Ticket<T>),
  Wait(Waiting<T>),
}

/// Whoever has it asks the server. When it is dropped, the next one can.
struct Ticket<T: Clone + Send + Sync + 'static> {
  cache: Arc<Cache<T>>,
  key: Key,
  landed: watch::Sender<Option<Landed<T>>>,
}

impl<T: Clone + Send + Sync + 'static> Ticket<T> {
  fn land(&self, landed: Landed<T>) {
    self.landed.send_replace(Some(landed));
  }
}

impl<T: Clone + Send + Sync + 'static> Drop for Ticket<T> {
  fn drop(&mut self) {
    lock(&self.cache.flights.0).remove(&self.key);
    self.cache.store.end_flight(&self.key.address);
  }
}

/// A part of a file.
#[derive(Clone)]
pub struct Part {
  pub range: Range<u64>,
  /// The key of the whole.
  pub whole: Key,
}

/// A request with an answer that is on its way.
struct Flight<S: Source> {
  source: S,
  request: Request,
  part: Option<Part>,
  old: Option<Arc<Entry>>,
}

impl<T: Clone + Send + Sync + 'static> Cache<T> {
  fn board(self: &Arc<Self>, key: Key) -> Boarding<T> {
    let mut flights = lock(&self.flights.0);
    match flights.entry(key) {
      Slot::Occupied(slot) => Boarding::Wait(slot.get().clone()),
      Slot::Vacant(slot) => {
        let (landed, waiting) = watch::channel(None);
        let key = slot.key().clone();
        slot.insert(waiting);
        self.store.begin_flight(&key.address);
        Boarding::Lead(Ticket {
          cache: Arc::clone(self),
          key,
          landed,
        })
      }
    }
  }

  /// Asks for a new answer in the background, unless somebody does already.
  pub fn refresh<S: Source<Trouble = T>>(
    self: &Arc<Self>,
    source: impl FnOnce() -> S,
    request: &Request,
    old: &Arc<Entry>,
  ) {
    let key = flight_key(request, &old.vary);
    if let Boarding::Lead(ticket) = self.board(key) {
      let flight = Flight {
        source: source(),
        request: request.clone(),
        part: None,
        old: Some(Arc::clone(old)),
      };
      tokio::spawn(flight.fly(ticket, None));
    }
  }

  /// Gets an answer that isn't there, or is old.
  pub async fn get<S: Source<Trouble = T>>(
    self: &Arc<Self>,
    source: S,
    request: &Request,
    part: Option<Part>,
    old: Option<Arc<Entry>>,
  ) -> Got<S> {
    let mut key = flight_key(request, old.as_ref().map_or(&Vary::new(), |old| &old.vary));
    for _ in 0..2 {
      if self.store.is_passing(&key) {
        return Got::Yourself;
      }
      let mut waiting = match self.board(key) {
        Boarding::Lead(ticket) => {
          let flight = Flight {
            source,
            request: request.clone(),
            part,
            old,
          };
          let (first, got) = oneshot::channel();
          // It goes on when this client leaves, because others may wait.
          tokio::spawn(flight.fly(ticket, Some(first)));
          return got.await.unwrap_or(Got::Yourself);
        }
        Boarding::Wait(waiting) => waiting,
      };
      let is_late = waiting.borrow().is_some();
      let landed = waiting.wait_for(Option::is_some).await;
      let landed = landed.ok().and_then(|landed| landed.clone());
      match landed {
        None | Some(Landed::Yourself) => return Got::Yourself,
        Some(Landed::Trouble(trouble)) => return Got::Trouble(trouble),
        Some(Landed::Entry(entry, how)) if fits(&entry.vary, &request.headers) => {
          let state = entry.freshness.state(SystemTime::now(), &request.wish());
          // Whoever asked before the server answered has a new answer in any case.
          if is_late && state != State::Fresh {
            return Got::Yourself;
          }
          let how = match how {
            How::Miss | How::Expired | How::Revalidated => How::Shared,
            other => other,
          };
          return Got::Entry(entry, how, None);
        }
        // The server gives this client another one. Now we know what it looks at.
        Some(Landed::Entry(entry, _)) => {
          let vary = vary_for(entry.vary.iter().map(|(name, _)| name), &request.headers);
          key = flight_key(request, &vary);
        }
      }
    }
    Got::Yourself
  }
}

/// Requests with the same one get the same answer, as far as we know before it comes.
fn flight_key(request: &Request, vary: &Vary) -> Key {
  let mut more = request.key.more.to_string();
  // Or somebody with a cookie could make everybody else wait for an answer that isn't kept.
  if may_be_personal(&request.headers) {
    more.push_str("\npersonal");
  }
  for (name, value) in vary {
    more.push('\n');
    more.push_str(name.as_str());
    if let Some(value) = value {
      more.push('=');
      more.push_str(value);
    }
  }
  Key {
    address: Arc::clone(&request.key.address),
    more: more.into(),
  }
}

impl<S: Source> Flight<S> {
  async fn fly(mut self, ticket: Ticket<S::Trouble>, mut first: Option<oneshot::Sender<Got<S>>>) {
    let cache = Arc::clone(&ticket.cache);
    let mut tell = |got: Got<S>| {
      if let Some(first) = first.take() {
        // The client may have left.
        let _ = first.send(got);
      }
    };
    let give = |entry: Arc<Entry>, how: How| {
      ticket.land(Landed::Entry(Arc::clone(&entry), how));
      let guard = entry.body.read(None);
      Got::Entry(entry, how, guard)
    };
    if let Some(entry) = self.look_again(&cache).await {
      tell(give(entry, How::Hit));
      return;
    }
    let born = cache.store.now();
    let mut headers = without_conditions(&self.request.headers);
    if let Some(part) = &self.part {
      let range = format!("bytes={}-{}", part.range.start, part.range.end - 1);
      if let Ok(range) = HeaderValue::from_str(&range) {
        headers.insert(header::RANGE, range);
      }
    }
    let plain = headers.clone();
    let old = self.old.clone();
    let mut is_checked = old
      .as_ref()
      .is_some_and(|old| add_conditions(&mut headers, &old.headers));
    let can_be_old = |old: &Arc<Entry>| {
      let state = old.freshness.state(SystemTime::now(), &self.request.wish());
      matches!(state, State::Old { on_error: true, .. })
    };
    let (asked, fetched) = loop {
      let asked = SystemTime::now();
      let fetched = match self.source.ask(headers).await {
        Ok(fetched) => fetched,
        Err(trouble) => {
          if let Some(old) = old.filter(can_be_old) {
            tell(give(old, How::Stale));
          } else {
            ticket.land(Landed::Trouble(trouble.clone()));
            tell(Got::Trouble(trouble));
          }
          return;
        }
      };
      let status = fetched.response.status();
      if let Some(old) = old
        .as_ref()
        .filter(|old| is_error(status) && can_be_old(old))
      {
        tell(give(Arc::clone(old), How::Stale));
        return;
      }
      if let Some(old) = old.as_ref().filter(|_| is_checked)
        && status == StatusCode::NOT_MODIFIED
      {
        if let Some(entry) = self.renewed(old, fetched.response.headers(), asked, born) {
          cache.keep(entry.clone());
          tell(give(Arc::new(entry), How::Revalidated));
          return;
        }
        // It can't be used as it is, so the server has to send all of it.
        is_checked = false;
        headers = plain.clone();
        continue;
      }
      break (asked, fetched);
    };
    let status = fetched.response.status();
    match self.judge(&cache, &fetched, asked, born) {
      None => {
        cache.store.let_pass(&ticket.key);
        if let Some(old) = old.filter(|_| !status.is_server_error()) {
          cache.remove(cache.store.forget(&old));
        }
        ticket.land(Landed::Yourself);
        // Without `Range`, the client gets everything, which it has to understand. But a long file
        // is better asked for again.
        let is_long = self.request.headers.contains_key(header::RANGE)
          && length_of(fetched.response.headers()).is_none_or(|length| length > MOST_INSTEAD);
        if self.part.is_some() || is_long {
          tell(Got::Yourself);
        } else {
          tell(Got::Passed(fetched));
        }
      }
      Some(entry) => {
        let how = if old.is_some() {
          How::Expired
        } else {
          How::Miss
        };
        tell(give(Arc::new(entry.clone()), how));
        fill(&cache, ticket, entry, fetched.response.into_body()).await;
      }
    }
  }

  /// Somebody may have been faster, or it is on disk.
  async fn look_again(&mut self, cache: &Arc<Cache<S::Trouble>>) -> Option<Arc<Entry>> {
    let request = &self.request;
    let found = cache.store.find(&request.key, &request.headers);
    let found = match found {
      None => cache.load(request).await,
      found => found,
    };
    if found.is_some() {
      self.old = found;
    }
    let old = self.old.as_ref()?;
    let state = old.freshness.state(SystemTime::now(), &request.wish());
    let is_mine = !old.freshness.is_guess || !may_be_personal(&request.headers);
    if !is_mine {
      self.old = None;
      return None;
    }
    (state == State::Fresh).then(|| Arc::clone(old))
  }

  /// The old answer after the server said that it is still right.
  fn renewed(
    &self,
    old: &Arc<Entry>,
    new: &HeaderMap,
    asked: SystemTime,
    born: u64,
  ) -> Option<Entry> {
    let now = SystemTime::now();
    let mut headers = renew(&old.headers, new)?;
    add_date(&mut headers, now);
    let freshness = judge(&Case {
      rules: &self.request.rules,
      request: &self.request.headers,
      status: whole(old.status),
      answer: &headers,
      asked,
      now,
    })?;
    let name = &self.request.rules.tags;
    let tags = if new.contains_key(name) {
      tags(new, name)
    } else {
      old.tags.clone()
    };
    headers.remove(name);
    Some(Entry {
      vary: vary(&headers, &self.request.headers),
      headers: with_own_values(&headers),
      freshness,
      tags,
      born,
      ..Entry::clone(old)
    })
  }

  /// `None` if nobody else may get it.
  fn judge(
    &self,
    cache: &Cache<S::Trouble>,
    fetched: &Fetched<S::More>,
    asked: SystemTime,
    born: u64,
  ) -> Option<Entry> {
    let now = SystemTime::now();
    let mut status = fetched.response.status();
    let mut headers = fetched.response.headers().clone();
    let mut key = self.request.key.clone();
    if let Some(part) = &self.part {
      key = part.whole.clone();
      let place = headers.get(header::CONTENT_RANGE);
      let place = place.and_then(read_content_range);
      if status == StatusCode::PARTIAL_CONTENT {
        match place {
          Some((range, length)) if range == (0..length) => {
            // The file is short, and this is all of it.
            headers.remove(header::CONTENT_RANGE);
            status = StatusCode::OK;
          }
          Some((range, length))
            if range.start == part.range.start && range.end == part.range.end.min(length) =>
          {
            key = self.request.key.clone();
          }
          _ => return None,
        }
      }
    } else if status == StatusCode::PARTIAL_CONTENT {
      return None;
    }
    if status == StatusCode::RANGE_NOT_SATISFIABLE {
      return None;
    }
    let length = length_of(&headers);
    if length.is_some_and(|length| length > cache.config.largest) {
      return None;
    }
    add_date(&mut headers, now);
    let freshness = judge(&Case {
      rules: &self.request.rules,
      request: &self.request.headers,
      status: whole(status),
      answer: &headers,
      asked,
      now,
    })?;
    let tags = tags(&headers, &self.request.rules.tags);
    headers.remove(&self.request.rules.tags);
    Some(Entry {
      key,
      vary: vary(&headers, &self.request.headers),
      status,
      headers: with_own_values(&headers),
      freshness,
      tags,
      names: fetched.names.clone(),
      body: Arc::new(Kept::default()),
      length,
      born,
    })
  }
}

/// The values of headers that just came are parts of the buffer they were read into, and would keep
/// all of it in memory: some 8 KB for an answer of 100 bytes.
fn with_own_values(headers: &HeaderMap) -> HeaderMap {
  let mut text = BytesMut::with_capacity(headers.values().map(HeaderValue::len).sum());
  let own = headers.iter().map(|(name, value)| {
    text.extend_from_slice(value.as_bytes());
    let own = HeaderValue::from_maybe_shared(text.split().freeze());
    (name.clone(), own.unwrap_or_else(|_| value.clone()))
  });
  own.collect()
}

fn length_of(headers: &HeaderMap) -> Option<u64> {
  let length = headers.get(header::CONTENT_LENGTH)?;
  length.to_str().ok()?.parse().ok()
}

/// A part is as fresh as the whole.
fn whole(status: StatusCode) -> StatusCode {
  if status == StatusCode::PARTIAL_CONTENT {
    StatusCode::OK
  } else {
    status
  }
}

/// Reads the body, for those who wait and for those who come later.
async fn fill<T: Clone + Send + Sync + 'static>(
  cache: &Arc<Cache<T>>,
  ticket: Ticket<T>,
  mut entry: Entry,
  mut body: Body,
) {
  let kept = Arc::clone(&entry.body);
  let mut ticket = Some(ticket);
  let mut size = 0;
  let is_whole = loop {
    let bytes = match body.frame().await {
      None => break true,
      Some(Err(_)) => break false,
      Some(Ok(frame)) => match frame.into_data() {
        Ok(bytes) => bytes,
        Err(_) => continue,
      },
    };
    if let Some(ticket) = &ticket {
      size += length(&bytes);
      let coming = cache.coming.fetch_add(length(&bytes), Ordering::Relaxed);
      if size > cache.config.largest || coming > cache.config.memory {
        // Those who read it get the rest, but it isn't kept.
        kept.flow();
        cache.store.let_pass(&ticket.key);
      }
    }
    if kept.is_flowing() && ticket.take().is_some() {
      cache.coming.fetch_sub(size, Ordering::Relaxed);
    }
    if !kept.push(bytes).await {
      break false;
    }
  };
  kept.finish(is_whole);
  if ticket.is_some() {
    if is_whole {
      entry.length = Some(size);
      cache.keep(entry);
    }
    // Only now, so that nobody asks again who comes in between.
    drop(ticket);
    cache.coming.fetch_sub(size, Ordering::Relaxed);
  }
}

#[cfg(test)]
mod tests {
  use bytes::Bytes;

  use super::*;

  #[test]
  fn kept_headers_let_go_of_the_buffer_they_came_in() {
    let read = Bytes::from(vec![b'a'; 8192]);
    let mut headers = HeaderMap::new();
    for part in [0..5, 5..9, 9..9] {
      let value = HeaderValue::from_maybe_shared(read.slice(part)).expect("a value");
      headers.append(header::VIA, value);
    }
    let own = with_own_values(&headers);
    assert_eq!(own, headers);
    drop(headers);
    assert!(read.is_unique(), "something still holds the whole buffer");
  }
}
