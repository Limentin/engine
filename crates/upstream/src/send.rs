use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::uri::{PathAndQuery, Scheme};
use http::{HeaderValue, Request, Response, Uri, header};
use http_body::Body;
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::{Client, Error as ClientError};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use limentin_config::Limits;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

/// How long an unused connection to a backend stays open, and how many of them per server.
const KEEP_UNUSED: Duration = Duration::from_secs(30);
const MOST_UNUSED: usize = 64;

/// Sends requests to backends over HTTP/1, and keeps connections for the next ones.
pub struct Backends<B> {
  client: Client<HttpConnector, B>,
  connect_timeout: Duration,
}

impl<B> Clone for Backends<B> {
  fn clone(&self) -> Self {
    Self {
      client: self.client.clone(),
      connect_timeout: self.connect_timeout,
    }
  }
}

impl<B> Backends<B>
where
  B: Body<Data = Bytes> + Send + Unpin + 'static,
  B::Error: Into<Box<dyn Error + Send + Sync>>,
{
  #[must_use]
  pub fn new(limits: &Limits) -> Self {
    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(limits.connect_timeout));
    connector.set_nodelay(true);
    let client = Client::builder(TokioExecutor::new())
      .pool_timer(TokioTimer::new())
      .pool_idle_timeout(KEEP_UNUSED)
      .pool_max_idle_per_host(MOST_UNUSED)
      .build(connector);
    Self {
      client,
      connect_timeout: limits.connect_timeout,
    }
  }

  /// Whether it already works by these limits, so that its connections can stay.
  #[must_use]
  pub fn fits(&self, limits: &Limits) -> bool {
    self.connect_timeout == limits.connect_timeout
  }

  /// # Errors
  /// When the backend can't be reached, or breaks the connection before it answers.
  pub async fn send(
    &self,
    mut request: Request<B>,
    server: SocketAddr,
    path: PathAndQuery,
  ) -> Result<Response<Incoming>, SendError> {
    let uri = Uri::builder()
      .scheme(Scheme::HTTP)
      .authority(server.to_string())
      .path_and_query(path);
    *request.uri_mut() = uri.build().map_err(SendError::Address)?;
    self
      .client
      .request(request)
      .await
      .map_err(SendError::Client)
  }

  /// Opens a connection for this request alone and writes `first` before everything else. A header
  /// of the PROXY protocol is about one client, so nobody else may use the connection.
  ///
  /// # Errors
  /// When the backend can't be reached, or breaks the connection before it answers.
  pub async fn send_after(
    &self,
    first: &[u8],
    mut request: Request<B>,
    server: SocketAddr,
    path: PathAndQuery,
  ) -> Result<Response<Incoming>, SendError> {
    let connect = async {
      let mut stream = TcpStream::connect(server).await?;
      stream.set_nodelay(true)?;
      stream.write_all(first).await?;
      Ok(stream)
    };
    let stream = timeout(self.connect_timeout, connect)
      .await
      .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
      .map_err(SendError::Connect)?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
      .await
      .map_err(SendError::Connection)?;
    // It ends with the answer, or when the client leaves and both halves are dropped.
    tokio::spawn(connection);
    *request.uri_mut() = path.into();
    request
      .headers_mut()
      .insert(header::CONNECTION, HeaderValue::from_static("close"));
    sender
      .send_request(request)
      .await
      .map_err(SendError::Connection)
  }
}

#[derive(Debug)]
pub enum SendError {
  Address(http::Error),
  Client(ClientError),
  Connect(io::Error),
  Connection(hyper::Error),
}

impl SendError {
  /// Whether it is certain that the backend saw nothing of the request.
  #[must_use]
  pub fn is_before_sending(&self) -> bool {
    match self {
      Self::Address(_) | Self::Connect(_) => true,
      Self::Client(error) => error.is_connect(),
      Self::Connection(_) => false,
    }
  }
}

impl std::fmt::Display for SendError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    // The first error only says that something failed, the last one says what.
    let mut error: &dyn Error = match self {
      Self::Address(error) => error,
      Self::Client(error) => error,
      Self::Connect(error) => error,
      Self::Connection(error) => error,
    };
    while let Some(source) = error.source() {
      error = source;
    }
    write!(f, "{error}")
  }
}

impl Error for SendError {}
