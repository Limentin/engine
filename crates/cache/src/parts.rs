//! Large files, of which each part is fetched and kept on its own.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::SystemTime;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use http_body::Frame;
use http_body_util::BodyExt;
use limentin_request::{Piece, Ranges, fit_to_request, read_content_range, read_ranges};
use tokio::sync::mpsc;

use crate::fetch::{How, Source};
use crate::flight::{Got, Part};
use crate::freshness::State;
use crate::store::{Entry, Key};
use crate::{Answer, Cache, Request, add_age, empty, respond};

/// What has to be the same in all parts, or they are of different files.
fn marks(headers: &HeaderMap) -> Option<[Option<&HeaderValue>; 2]> {
  let tag = headers.get(header::ETAG);
  let tag = tag.filter(|tag| !tag.as_bytes().starts_with(b"W/"));
  let date = headers.get(header::LAST_MODIFIED);
  (tag.is_some() || date.is_some()).then_some([tag, date])
}

/// Where a client begins to read, if it can be told without the length.
fn start(headers: &HeaderMap) -> u64 {
  // No file is that long. What counts from the end begins behind that.
  const FAR: u64 = 1 << 60;
  let start = match read_ranges(headers, u64::MAX) {
    Ranges::Some(ranges) => ranges.first().map_or(0, |range| range.start),
    Ranges::All | Ranges::Nowhere => 0,
  };
  if start < FAR { start } else { 0 }
}

/// A file whose parts are fetched while a client reads it.
struct Joined<S: Source> {
  cache: Arc<Cache<S::Trouble>>,
  source: S,
  request: Request,
  size: u64,
  first: (u64, Arc<Entry>),
}

impl<T: Clone + Send + Sync + 'static> Cache<T> {
  /// One part, from the cache if it is there.
  async fn part<S: Source<Trouble = T>>(
    self: &Arc<Self>,
    source: S,
    request: &Request,
    size: u64,
    number: u64,
  ) -> Got<S> {
    let whole = request.key.clone();
    let start = number.saturating_mul(size);
    let part = Request {
      key: Key {
        address: Arc::clone(&whole.address),
        more: format!("{}\npart {number} of {size}", whole.more).into(),
      },
      ..request.clone()
    };
    let old = self.store.find(&part.key, &part.headers);
    if let Some(entry) = &old {
      let state = entry.freshness.state(SystemTime::now(), &part.wish());
      if state == State::Fresh {
        return Got::Entry(Arc::clone(entry), How::Hit, None);
      }
    }
    let range = start..start.saturating_add(size);
    self
      .get(source, &part, Some(Part { range, whole }), old)
      .await
  }

  pub async fn in_parts<S: Source<Trouble = T>>(
    self: &Arc<Self>,
    source: S,
    request: Request,
    size: u64,
  ) -> Answer<S> {
    let number = start(&request.headers) / size;
    let got = self.part(source.clone(), &request, size, number).await;
    let (entry, how, guard) = match got {
      Got::Entry(entry, how, guard) => (entry, how, guard),
      Got::Passed(_) | Got::Yourself => return Answer::Yourself,
      Got::Trouble(trouble) => return Answer::Trouble(trouble),
    };
    if entry.status != StatusCode::PARTIAL_CONTENT {
      return respond(&request, &entry, how, guard);
    }
    let place = entry.headers.get(header::CONTENT_RANGE);
    let Some((_, length)) = place.and_then(read_content_range) else {
      return Answer::Yourself;
    };
    if marks(&entry.headers).is_none() {
      return Answer::Yourself;
    }
    let mut headers = entry.headers.clone();
    headers.remove(header::CONTENT_RANGE);
    add_age(&mut headers, &entry, how);
    let mark = fastrand::u64(..);
    let (status, pieces) = fit_to_request(&request.headers, &mut headers, length, mark);
    let names = entry.names.clone();
    let body = if request.is_head || pieces.is_empty() {
      empty()
    } else {
      let (to, from) = mpsc::channel(1);
      let joined = Joined {
        cache: Arc::clone(self),
        source,
        request,
        size,
        first: (number, entry),
      };
      tokio::spawn(async move {
        let sent = joined.send(pieces, &to).await;
        drop(guard);
        if let Err(error) = sent {
          let _ = to.send(Err(error)).await;
        }
      });
      Frames(from).boxed_unsync()
    };
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    Answer::Kept {
      response,
      names,
      how,
    }
  }
}

type Sender = mpsc::Sender<io::Result<Bytes>>;

impl<S: Source> Joined<S> {
  async fn send(self, pieces: Vec<Piece>, to: &Sender) -> io::Result<()> {
    for piece in pieces {
      let mut range = match piece {
        Piece::Part(range) => range,
        Piece::Text(text) => {
          if to.send(Ok(text.into())).await.is_err() {
            return Ok(());
          }
          continue;
        }
      };
      while !range.is_empty() {
        let number = range.start / self.size;
        let start = number * self.size;
        let end = range.end.min(start + self.size);
        let (entry, _guard) = self.entry(number).await?;
        let part = Piece::Part(range.start - start..end - start);
        let mut reader = entry
          .body
          .read(Some(vec![part]))
          .ok_or(io::ErrorKind::NotFound)?;
        while let Some(frame) = reader.frame().await {
          if let Ok(bytes) = frame?.into_data()
            && to.send(Ok(bytes)).await.is_err()
          {
            // The client left.
            return Ok(());
          }
        }
        range.start = end;
      }
    }
    Ok(())
  }

  async fn entry(&self, number: u64) -> io::Result<(Arc<Entry>, Option<crate::kept::Reader>)> {
    let (first, entry) = &self.first;
    if number == *first {
      return Ok((Arc::clone(entry), None));
    }
    let part = self
      .cache
      .part(self.source.clone(), &self.request, self.size, number);
    match part.await {
      Got::Entry(other, _, guard) if marks(&other.headers) == marks(&entry.headers) => {
        Ok((other, guard))
      }
      // The file is another one now. The client sees that its answer broke off.
      _ => Err(io::ErrorKind::InvalidData.into()),
    }
  }
}

/// A body that comes from a channel.
struct Frames(mpsc::Receiver<io::Result<Bytes>>);

impl http_body::Body for Frames {
  type Data = Bytes;
  type Error = Box<dyn std::error::Error + Send + Sync>;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
    let next = self.0.poll_recv(cx);
    next.map(|bytes| bytes.map(|bytes| bytes.map(Frame::data).map_err(Into::into)))
  }
}
