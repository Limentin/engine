use http::{HeaderMap, HeaderValue, Response, StatusCode, Version, header};
use http_body::Body as _;
use limentin_base::Place;
use limentin_http::{Body, full, grpc_refusal, remove_connection_headers};
use limentin_upstream::Taken;
use tokio::sync::oneshot;

use crate::session::Over;

pub use limentin_quic::Silence;

/// Why the gateway answers itself.
#[derive(Clone, Debug)]
pub struct Failure {
  pub status: StatusCode,
  pub text: String,
  /// What the client doesn't get to know.
  pub cause: Option<String>,
  /// Such as what the client has to do to get in.
  pub headers: HeaderMap,
}

impl Failure {
  pub fn new(status: StatusCode, text: impl Into<String>) -> Self {
    Self {
      status,
      text: text.into(),
      cause: None,
      headers: HeaderMap::new(),
    }
  }

  pub fn bad_request(text: impl Into<String>) -> Self {
    Self::new(StatusCode::BAD_REQUEST, text)
  }

  pub fn into_reply(self, grpc: bool) -> Reply {
    let mut response = if grpc {
      grpc_refusal(self.status, &self.text)
    } else {
      own_answer(self.status, &self.text)
    };
    response.headers_mut().extend(self.headers);
    Reply {
      status: self.status,
      ..Reply::own(response)
    }
  }
}

/// An answer on its way to the rules about answers.
pub struct Reply {
  pub response: Response<Body>,
  /// What rules see. gRPC has its own statuses, and then the one of HTTP is always 200.
  pub status: StatusCode,
  pub from: Option<From>,
  /// It belongs to a WebSocket or a `WebTransport` session now, and no rule may touch it.
  pub switched: bool,
  /// Ends with it. A session says what it was.
  pub lives: Option<oneshot::Receiver<Over>>,
}

/// The server that answered.
pub struct From {
  /// Nothing if the answer comes from the cache.
  pub server: Option<String>,
  /// What it may call itself: `host:port` of the config, and its address.
  pub names: Vec<String>,
}

impl From {
  pub fn of(taken: &Taken) -> Self {
    let server = taken.server();
    let names = match server.address {
      Place::Ip(address) => vec![
        format!("{}:{}", server.host, address.port()),
        address.to_string(),
      ],
      Place::Unix(_) => vec![server.host.to_owned()],
    };
    Self {
      server: Some(taken.label().to_owned()),
      names,
    }
  }
}

impl Reply {
  /// Takes off what was only between us and the backend.
  pub fn from_backend(response: Response<Body>, from: From) -> Self {
    Self {
      status: response.status(),
      response: Self::clean(response),
      from: Some(from),
      switched: false,
      lives: None,
    }
  }

  pub fn clean(mut response: Response<Body>) -> Response<Body> {
    remove_connection_headers(response.headers_mut());
    *response.version_mut() = Version::HTTP_11;
    response.extensions_mut().clear();
    response
  }

  /// An answer of the gateway itself.
  pub fn own(response: Response<Body>) -> Self {
    Self {
      status: response.status(),
      response,
      from: None,
      switched: false,
      lives: None,
    }
  }

  /// The client gets nothing at all.
  pub fn silence() -> Self {
    let mut response = Response::new(full(""));
    // NGINX has made this number known.
    *response.status_mut() = StatusCode::from_u16(444).unwrap_or(StatusCode::FORBIDDEN);
    response.extensions_mut().insert(Silence);
    Self::own(response)
  }
}

pub fn plain_answer(text: String) -> Response<Body> {
  Response::new(full(text))
}

fn own_answer(status: StatusCode, text: &str) -> Response<Body> {
  let mut response = Response::new(full(format!("{text}\n")));
  *response.status_mut() = status;
  let headers = response.headers_mut();
  headers.insert(
    header::CONTENT_TYPE,
    HeaderValue::from_static("text/plain; charset=utf-8"),
  );
  if status == StatusCode::BAD_REQUEST {
    // Whatever follows a request we don't understand isn't read as another request.
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
  }
  response
}

/// Takes the body out of an answer that can't have one, and only says how long it would be.
pub fn without_body(response: Response<Body>) -> Response<Body> {
  let length = response.body().size_hint().exact();
  let mut response = response.map(|_| full(""));
  let is_head = !matches!(
    response.status(),
    StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
  );
  if let Some(length) = length.filter(|_| is_head) {
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
  }
  response
}
