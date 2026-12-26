//! Questions that the gateway asks for itself, such as for the keys of an identity provider.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::uri::PathAndQuery;
use http::{Request, Response, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::handshake;
use hyper_util::rt::TokioIo;
use limentin_access::{AnyWeb, Asking, Web};
use limentin_config::{PoolTls, PostQuantum, TlsVersion};
use limentin_tls::BackendTls;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const TIMEOUT: Duration = Duration::from_secs(10);
const LARGEST: usize = 1024 * 1024;

/// Opens a connection for each question. There are few of them.
struct Outside {
  /// Or why there is none. A provider on this computer needs none.
  tls: Result<Arc<BackendTls>, String>,
}

/// # Errors
/// When the file with the authorities can't be used.
pub fn outside(authorities: Option<&PathBuf>) -> Result<AnyWeb, String> {
  let options = PoolTls {
    name: None,
    authorities: authorities.cloned(),
    names: Vec::new(),
    verify: true,
    client: None,
    min_version: TlsVersion::V1_2,
    post_quantum: PostQuantum::Preferred,
    alpn: Vec::new(),
    start: None,
    post_quantum_certificates: false,
  };
  let tls = BackendTls::load(&options, None).map(Arc::new);
  if authorities.is_some() {
    tls.as_ref().map_err(Clone::clone)?;
  }
  Ok(Arc::new(Outside { tls }))
}

impl Web for Outside {
  fn ask(&self, request: Request<Bytes>) -> Asking {
    let tls = self.tls.clone();
    Box::pin(async move {
      let address = request.uri().clone();
      let answer = timeout(TIMEOUT, ask(tls, request)).await;
      let answer = answer.unwrap_or_else(|_| Err("no answer in time".to_owned()));
      answer.map_err(|error| format!("{}: {error}", address.host().unwrap_or_default()))
    })
  }
}

async fn ask(
  tls: Result<Arc<BackendTls>, String>,
  mut request: Request<Bytes>,
) -> Result<Response<Bytes>, String> {
  let uri = request.uri().clone();
  let host = uri.host().ok_or("the address has no host")?;
  let is_tls = uri.scheme_str() == Some("https");
  let port = uri.port_u16().unwrap_or(if is_tls { 443 } else { 80 });
  let place = uri.path_and_query().map_or("/", PathAndQuery::as_str);
  *request.uri_mut() = place.parse::<Uri>().map_err(|error| error.to_string())?;
  let named = uri.authority().map_or(host, |named| named.as_str());
  let named = HeaderValue::from_str(named).map_err(|error| error.to_string())?;
  request.headers_mut().insert(header::HOST, named);
  let request = request.map(Full::new);
  let inner = host.trim_start_matches('[').trim_end_matches(']');
  let stream = TcpStream::connect((inner, port)).await;
  let stream = stream.map_err(|error| format!("no connection: {error}"))?;
  if !is_tls {
    return send(stream, request).await;
  }
  let tls = tls?;
  let connector = TlsConnector::from(Arc::clone(tls.config(false)));
  let stream = connector.connect(tls.name(host)?, stream).await;
  send(stream.map_err(|error| format!("no TLS: {error}"))?, request).await
}

async fn send(
  stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
  request: Request<Full<Bytes>>,
) -> Result<Response<Bytes>, String> {
  let wrong = |error: hyper::Error| error.to_string();
  let (mut sender, connection) = handshake(TokioIo::new(stream)).await.map_err(wrong)?;
  // It ends with the sender.
  tokio::spawn(connection);
  let answer = sender.send_request(request).await.map_err(wrong)?;
  let (parts, body) = answer.into_parts();
  let body = Limited::new(body, LARGEST).collect().await;
  let body = body.map_err(|error| error.to_string())?.to_bytes();
  Ok(Response::from_parts(parts, body))
}
