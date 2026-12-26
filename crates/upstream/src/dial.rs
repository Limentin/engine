//! New connections to the servers of a pool.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use limentin_tls::BackendTls;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// How to connect to the servers of one pool.
#[derive(Clone)]
pub struct Dial {
  pub tls: Option<Arc<BackendTls>>,
  pub http2: bool,
  pub timeout: Duration,
}

/// What a connection has to be good for.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Purpose {
  Requests,
  /// Leaves HTTP after the first request, which only works with HTTP/1.
  Upgrade,
}

pub struct Wire {
  pub stream: Stream,
  pub http2: bool,
}

pub enum Stream {
  Plain(TcpStream),
  Tls(Box<TlsStream<TcpStream>>),
}

impl Dial {
  /// Connects, writes `first`, and only then starts TLS. `host` is the name of the server.
  pub async fn connect(
    &self,
    address: SocketAddr,
    host: &str,
    first: &[u8],
    purpose: Purpose,
  ) -> io::Result<Wire> {
    let http2 = self.http2 && purpose == Purpose::Requests;
    let connect = async {
      let mut stream = TcpStream::connect(address).await?;
      stream.set_nodelay(true)?;
      if !first.is_empty() {
        stream.write_all(first).await?;
      }
      let Some(tls) = &self.tls else {
        let stream = Stream::Plain(stream);
        return Ok(Wire { stream, http2 });
      };
      let name = tls.name(host).map_err(io::Error::other)?;
      let connector = TlsConnector::from(Arc::clone(tls.config(http2)));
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

  /// Whether connections made by one are as good as those made by the other.
  pub fn is_like(&self, other: &Self) -> bool {
    let same_tls = match (&self.tls, &other.tls) {
      (None, None) => true,
      (Some(one), Some(other)) => one.is_like(other),
      _ => false,
    };
    same_tls && self.http2 == other.http2 && self.timeout == other.timeout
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
