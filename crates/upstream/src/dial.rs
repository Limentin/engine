//! New connections to the servers of a pool.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Request};
use limentin_base::Place;
use limentin_config::{Keep, Source, StartTls};
use limentin_tls::BackendTls;
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket, UnixStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::socket;

/// How to connect to the servers of one pool.
#[derive(Clone)]
pub struct Dial {
  pub tls: Option<Arc<BackendTls>>,
  pub http2: bool,
  pub timeout: Duration,
  /// Which connections stay open for the next requests.
  pub keep: Keep,
  pub source: Source,
  /// For health checks of servers that speak something else, which happens elsewhere.
  pub other: Option<OtherWay>,
}

/// What asks a server over HTTP/3 or `FastCGI`, because this crate can't do it.
#[derive(Clone)]
pub struct OtherWay {
  pub asker: Arc<dyn AskOtherwise>,
  /// Whether a server is of no use without it.
  pub is_only_way: bool,
}

pub trait AskOtherwise: Send + Sync {
  /// Sends a request with a whole address to the server with this address and name, over a
  /// connection of its own.
  fn ask<'a>(&'a self, address: Place, host: &'a str, request: Request<Bytes>) -> Asking<'a>;
}

pub type Asking<'a> = Pin<Box<dyn Future<Output = Result<Asked, NoAnswer>> + Send + 'a>>;

/// A whole answer.
pub struct Asked {
  pub head: http::response::Parts,
  pub body: Bytes,
  pub trailers: Option<HeaderMap>,
}

pub enum NoAnswer {
  NoConnection(String),
  Broken(String),
}

/// Where a connection goes.
#[derive(Clone, Copy)]
pub struct To<'a> {
  pub address: Place,
  /// The name of the server.
  pub host: &'a str,
  /// What it gets before anything else, even before TLS.
  pub first: &'a [u8],
  pub purpose: Purpose,
  /// Whom it is for, if it is only for one.
  pub client: Option<SocketAddr>,
}

/// What a connection has to be good for.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Purpose {
  Requests,
  /// Leaves HTTP after the first request, which only works with HTTP/1.
  Upgrade,
  /// Bytes that we don't look at. If the client itself starts TLS with the server, this is what the
  /// server wants to hear before.
  Stream(Option<StartTls>),
}

pub struct Wire {
  pub stream: Stream,
  pub http2: bool,
}

pub enum Stream {
  Plain(TcpStream),
  Unix(UnixStream),
  Tls(Box<TlsStream<TcpStream>>),
}

impl Dial {
  /// # Errors
  /// When there is no connection in time.
  pub async fn connect(&self, to: To<'_>) -> io::Result<Wire> {
    let To {
      address,
      host,
      first,
      purpose,
      client,
    } = to;
    let http2 = self.http2 && purpose == Purpose::Requests;
    let connect = async {
      let address = match address {
        Place::Ip(address) => address,
        Place::Unix(socket) => {
          let mut stream = UnixStream::connect(socket.path()).await?;
          stream.write_all(first).await?;
          let stream = Stream::Unix(stream);
          return Ok(Wire { stream, http2 });
        }
      };
      let mut stream = socket::connect(&self.source, address, client).await?;
      stream.set_nodelay(true)?;
      if !first.is_empty() {
        stream.write_all(first).await?;
      }
      if let Purpose::Stream(start) = purpose {
        // A silent connection may be needed again much later, or its server gone for ever.
        SockRef::from(&stream).set_keepalive(true)?;
        let start = start.or(self.tls.as_ref().and_then(|tls| tls.start()));
        if let Some(start) = start {
          ask_for_tls(&mut stream, start).await?;
        }
      }
      let Some(tls) = &self.tls else {
        let stream = Stream::Plain(stream);
        return Ok(Wire { stream, http2 });
      };
      let name = tls.name(host).map_err(io::Error::other)?;
      let connector = TlsConnector::from(Arc::clone(match purpose {
        Purpose::Stream(_) => tls.for_streams(),
        _ => tls.config(http2),
      }));
      let stream = connector.connect(name, stream).await?;
      let (_, connection) = stream.get_ref();
      tls.counts.add(connection);
      let http2 = connection.alpn_protocol() == Some(b"h2");
      let stream = Stream::Tls(Box::new(stream));
      Ok(Wire { stream, http2 })
    };
    timeout(self.timeout, connect).await.unwrap_or_else(|_| {
      Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "no connection in time",
      ))
    })
  }

  /// A socket for the datagrams of one client.
  ///
  /// # Errors
  /// When the system has none left, or the config wants an address that isn't there.
  pub fn open_udp(&self, address: Place, client: Option<SocketAddr>) -> io::Result<UdpSocket> {
    let address = address.ip();
    let address = address.ok_or_else(|| io::Error::other("a Unix socket takes no datagrams"))?;
    socket::open_udp(&self.source, address, client)
  }

  /// Whether connections made by one are as good as those made by the other.
  pub fn is_like(&self, other: &Self) -> bool {
    let same_tls = match (&self.tls, &other.tls) {
      (None, None) => true,
      (Some(one), Some(other)) => one.is_like(other),
      _ => false,
    };
    same_tls
      && self.http2 == other.http2
      && self.timeout == other.timeout
      && self.keep == other.keep
      && self.source == other.source
      && match (&self.other, &other.other) {
        (None, None) => true,
        (Some(one), Some(other)) => {
          one.is_only_way == other.is_only_way && Arc::ptr_eq(&one.asker, &other.asker)
        }
        _ => false,
      }
  }
}

async fn ask_for_tls(stream: &mut TcpStream, start: StartTls) -> io::Result<()> {
  stream.write_all(&start.question()).await?;
  match stream.read_u8().await? {
    b'S' => Ok(()),
    _ => Err(io::Error::other("the server doesn't speak TLS")),
  }
}

/// Runs the same call on the stream inside.
macro_rules! inside {
  ($self:ident, $stream:ident => $call:expr) => {
    match $self.get_mut() {
      Stream::Plain(stream) => {
        let $stream = Pin::new(stream);
        $call
      }
      Stream::Unix(stream) => {
        let $stream = Pin::new(stream);
        $call
      }
      Stream::Tls(stream) => {
        let $stream = Pin::new(stream);
        $call
      }
    }
  };
}

impl AsyncRead for Stream {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buffer: &mut ReadBuf<'_>,
  ) -> Poll<io::Result<()>> {
    inside!(self, stream => stream.poll_read(cx, buffer))
  }
}

impl AsyncWrite for Stream {
  fn poll_write(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    bytes: &[u8],
  ) -> Poll<io::Result<usize>> {
    inside!(self, stream => stream.poll_write(cx, bytes))
  }

  fn poll_write_vectored(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    pieces: &[io::IoSlice<'_>],
  ) -> Poll<io::Result<usize>> {
    inside!(self, stream => stream.poll_write_vectored(cx, pieces))
  }

  fn is_write_vectored(&self) -> bool {
    match self {
      Self::Plain(stream) => stream.is_write_vectored(),
      Self::Unix(stream) => stream.is_write_vectored(),
      Self::Tls(stream) => stream.is_write_vectored(),
    }
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    inside!(self, stream => stream.poll_flush(cx))
  }

  fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    inside!(self, stream => stream.poll_shutdown(cx))
  }
}
