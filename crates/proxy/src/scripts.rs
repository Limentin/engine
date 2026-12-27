//! Pools whose servers speak `FastCGI`, such as the one of PHP.

use std::sync::Arc;

use bytes::Bytes;
use http::uri::PathAndQuery;
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body::Body as _;
use http_body_util::{BodyExt, Limited};
use limentin_base::Place;
use limentin_config::Pool;
use limentin_expression::Found;
use limentin_fastcgi::{About, CallError, Clients, Connect, Connecting, Wire};
use limentin_http::{Body, full};
use limentin_upstream::{AskOtherwise, Asked, Asking, Dial, NoAnswer, OtherWay, Purpose, To};

use crate::exchange::Way;
use crate::reply::Failure;
use crate::visit::Visit;

/// Far more than an answer about health needs.
const LARGEST_ANSWER: usize = 4096;

/// The connections to the servers of one pool.
pub struct Scripts {
  clients: Clients,
  dial: Dial,
}

struct Dialer(Dial);

impl Connect for Dialer {
  fn connect(&self, address: Place) -> Connecting<'_> {
    Box::pin(async move {
      let to = To {
        address,
        host: "",
        first: &[],
        purpose: Purpose::Requests,
        client: None,
      };
      Ok(Box::new(self.0.connect(to).await?.stream) as Box<dyn Wire>)
    })
  }
}

impl Scripts {
  /// `known` stays if the config didn't change anything about its connections.
  pub fn of(pool: &Pool, known: Option<&Arc<Self>>) -> Option<Arc<Self>> {
    let settings = pool.fastcgi.as_ref()?;
    let dial = Dial {
      tls: None,
      http2: false,
      timeout: pool.connect_timeout,
      keep: pool.keep,
      source: pool.source.clone(),
      other: None,
    };
    let is_same =
      |known: &&Arc<Self>| known.clients.settings() == settings && known.dial.is_like(&dial);
    if let Some(known) = known.filter(is_same) {
      return Some(Arc::clone(known));
    }
    let connect = Box::new(Dialer(dial.clone()));
    let clients = Clients::new(pool.name.clone(), Arc::clone(settings), connect);
    Some(Arc::new(Self { clients, dial }))
  }

  /// What health checks use.
  pub fn asker(self: &Arc<Self>) -> OtherWay {
    OtherWay {
      asker: Arc::clone(self) as Arc<dyn AskOtherwise>,
      is_only_way: true,
    }
  }

  /// `way` is all that is known when nobody told more with [`prepare`].
  pub async fn send(
    &self,
    mut request: Request<Body>,
    path: &PathAndQuery,
    place: Place,
    way: &Way,
  ) -> Result<Response<Body>, CallError> {
    let about = request.extensions_mut().remove::<Arc<About>>();
    let about = about.unwrap_or_else(|| {
      let host = request.headers().get(header::HOST);
      let host = host.and_then(|host| host.to_str().ok()).unwrap_or("");
      Arc::new(About {
        client: way.client,
        local: way.local,
        is_https: false,
        host: host.to_owned(),
        target: None,
        user: None,
        params: Vec::new(),
      })
    });
    let answer = self.clients.send(request, path, &about, place).await?;
    Ok(answer.map(|body| body.map_err(Into::into).boxed_unsync()))
  }
}

/// Before a request goes to scripts: they want to know more about it than its head says, and how
/// long its body is.
pub async fn prepare(visit: &mut Visit<'_>, scripts: &Scripts) -> Result<(), Failure> {
  let settings = scripts.clients.settings();
  if !visit.body.is_end_stream() && !visit.parts.headers.contains_key(header::CONTENT_LENGTH) {
    let whole = visit.read_ahead(settings.unknown_length).await?;
    let whole = whole.ok_or_else(|| {
      let text = "say how long the body is, it is too long to find out";
      Failure::new(StatusCode::LENGTH_REQUIRED, text)
    })?;
    let length = HeaderValue::from(whole.len());
    visit.parts.headers.insert(header::CONTENT_LENGTH, length);
  }
  let (known, nothing) = (&visit.known, Found::default());
  let params = settings.params.iter().map(|(name, value)| {
    let value = value.fill(known, &nothing);
    (name.clone(), value.into_owned())
  });
  let about = About {
    client: visit.way.client,
    local: visit.way.local,
    is_https: known.scheme == "https",
    host: known.host.clone(),
    target: Some(known.sent_target().into_owned()),
    user: known.user.clone(),
    params: params.collect(),
  };
  visit.parts.extensions.insert(Arc::new(about));
  Ok(())
}

impl AskOtherwise for Scripts {
  fn ask<'a>(&'a self, place: Place, host: &'a str, request: Request<Bytes>) -> Asking<'a> {
    let broken = |error: &dyn std::fmt::Display| NoAnswer::Broken(error.to_string());
    Box::pin(async move {
      let path = request.uri().path_and_query().cloned();
      let path = path.unwrap_or_else(|| PathAndQuery::from_static("/"));
      let nobody = ([127, 0, 0, 1], 0).into();
      let about = About {
        client: nobody,
        local: nobody,
        is_https: false,
        host: host.to_owned(),
        target: None,
        user: None,
        params: Vec::new(),
      };
      let answer = self.clients.send(request.map(full), &path, &about, place);
      let answer = answer.await.map_err(|error| match error {
        CallError::Unsent(reason) => NoAnswer::NoConnection(reason),
        other => broken(&other),
      })?;
      let (head, body) = answer.into_parts();
      let body = Limited::new(body, LARGEST_ANSWER).collect().await;
      let body = body.map_err(|error| broken(&error))?.to_bytes();
      Ok(Asked {
        head,
        body,
        trailers: None,
      })
    })
  }
}
