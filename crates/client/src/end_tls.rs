//! The handshake with a client.

use std::sync::Arc;
use std::time::Duration;

use limentin_tls::{Identity, is_post_quantum};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{ProtocolVersion, ServerConfig};
use tokio_rustls::server::TlsStream;

use crate::{TlsFacts, certificate_header};

/// The handshake with a client, and what it says about it.
///
/// # Errors
/// When there is none in time, or it fails.
pub async fn end_tls<S>(
  stream: S,
  config: Arc<ServerConfig>,
  tls: &limentin_tls::Listener,
  patience: Duration,
) -> Result<(TlsStream<S>, TlsFacts), String>
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let accept = TlsAcceptor::from(config).accept(stream);
  let stream = timeout(patience, accept)
    .await
    .map_err(|_| "no TLS handshake in time".to_owned())?
    .map_err(|error| format!("TLS: {error}"))?;
  let (_, connection) = stream.get_ref();
  tls.counts.add(connection);
  let host = connection.server_name().map(str::to_ascii_lowercase);
  let certificate = connection.peer_certificates().and_then(<[_]>::first);
  let facts = TlsFacts {
    version: match connection.protocol_version() {
      Some(ProtocolVersion::TLSv1_3) => "1.3",
      _ => "1.2",
    },
    alpn: connection
      .alpn_protocol()
      .map(|name| String::from_utf8_lossy(name).into_owned()),
    post_quantum: connection
      .negotiated_key_exchange_group()
      .is_some_and(|group| is_post_quantum(group.name())),
    certificates: tls.certificates(host.as_deref()),
    client: certificate.and_then(|certificate| certificate_header(certificate)),
    identity: certificate.and_then(|certificate| Identity::of(certificate)),
    host,
  };
  Ok((stream, facts))
}
