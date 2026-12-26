//! TCP connections that aren't about HTTP: which stream takes them, and their way to a server and
//! back.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use http::StatusCode;
use limentin_client::write_header;
use limentin_config::{Limits, Protocol, StartTls, Stream};
use limentin_rules::select_stream;
use limentin_stream::{End, Rewind, Started, carry, carry_changed, read_hello, wait_for_tls};
use limentin_upstream::{Purpose, Taken, To, Wire};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::forward::Ends;
use crate::gateway::Gateway;
use crate::listen::end_tls;
use crate::plugins::{change_bytes, open_for_stream};
use crate::snapshot::Snapshot;
use crate::talk::{Between, Talk, Verdict, may_try_again};

/// What an address without HTTP makes of a connection.
pub enum Door {
  /// It is taken care of.
  Done,
  /// No stream wants it, but a virtual server is here too.
  Http(Rewind<TcpStream>),
}

/// Lets in a connection to an address with streams.
pub async fn let_in(
  mut client: TcpStream,
  ends: &mut Ends,
  snapshot: Arc<Snapshot>,
  gateway: &Arc<Gateway>,
) -> Result<Door, String> {
  let address = ends.listen;
  let limits = snapshot.config.limits.clone();
  let has_tls = snapshot.tls.get(address).is_some();
  let here = || snapshot.streams(Protocol::Tcp, address);
  let start = here().next().and_then(|stream| stream.start_tls);
  let is_passed = here().any(|stream| stream.pass_tls);
  if !has_tls && !is_passed {
    let streams = &snapshot.config.streams;
    let stream = select_stream(streams, Protocol::Tcp, address, None);
    let stream = stream.ok_or("no stream is here")?.clone();
    let mut talk = Talk::new(Some(Arc::clone(gateway)), &stream, between(ends));
    let Some(_inside) = talk.enter(&snapshot, &stream) else {
      return Ok(Door::Done);
    };
    run(client, talk, ends, snapshot, &stream, &limits, None).await;
    return Ok(Door::Done);
  }

  let mut head = Vec::new();
  let mut asked = None;
  let hello = timeout(limits.header_timeout, async {
    if let Some(start) = start {
      let started = wait_for_tls(&mut client, start).await;
      match started.map_err(|error| error.to_string())? {
        Started::Asked => asked = Some(start),
        Started::AtOnce(bytes) => head = bytes,
      }
    }
    let hello = read_hello(&mut client, &mut head).await;
    hello.map_err(|error| error.to_string())
  });
  let hello = hello
    .await
    .map_err(|_| "no TLS handshake in time".to_owned())??;
  let client = Rewind::new(head, client);
  let streams = &snapshot.config.streams;
  let host = hello.host.as_deref();
  let Some(stream) = select_stream(streams, Protocol::Tcp, address, host) else {
    let mut servers = snapshot.config.virtual_servers.iter();
    if servers.any(|server| server.enabled && server.listen.contains(&address)) {
      return Ok(Door::Http(client));
    }
    return Err(format!("no stream is for {}", host.unwrap_or("no host")));
  };
  let stream = stream.clone();
  let mut talk = Talk::new(Some(Arc::clone(gateway)), &stream, between(ends));
  talk.hello = Some(hello);
  // Before the handshake, which costs more than all the rest.
  let Some(_inside) = talk.enter(&snapshot, &stream) else {
    return Ok(Door::Done);
  };
  if stream.pass_tls {
    run(client, talk, ends, snapshot, &stream, &limits, asked).await;
    return Ok(Door::Done);
  }
  end(client, talk, ends, snapshot, &stream, &limits).await?;
  Ok(Door::Done)
}

fn between(ends: &Ends) -> Between {
  Between {
    listen: ends.listen,
    local: ends.local,
    client: ends.client,
    private_link: ends.private_link.clone(),
  }
}

/// The gateway speaks TLS with the client, and the server gets what was inside.
async fn end(
  client: Rewind<TcpStream>,
  mut talk: Talk,
  ends: &Ends,
  snapshot: Arc<Snapshot>,
  stream: &Stream,
  limits: &Limits,
) -> Result<(), String> {
  let config = snapshot.tls.for_stream(&stream.name, ends.listen);
  let listener = snapshot.tls.get(ends.listen);
  let (config, listener) = config.zip(listener).ok_or("nobody can end TLS here")?;
  let ended = end_tls(client, Arc::clone(config), listener, limits);
  let (client, facts) = Box::pin(ended).await?;
  talk.tls = Some(facts);
  run(client, talk, ends, snapshot, stream, limits, None).await;
  Ok(())
}

/// From the rules to the end of the connection.
async fn run<S>(
  mut client: S,
  mut talk: Talk,
  ends: &Ends,
  snapshot: Arc<Snapshot>,
  stream: &Stream,
  limits: &Limits,
  asked: Option<StartTls>,
) where
  S: AsyncRead + AsyncWrite + Unpin + Send,
{
  let (verdict, passes) = talk.decide(&snapshot, stream);
  let pool = match verdict {
    Verdict::Refuse => return,
    Verdict::Answer(answer) => {
      let say = async {
        client.write_all(&answer).await?;
        client.shutdown().await
      };
      talk.finished = matches!(timeout(limits.idle_timeout, say).await, Ok(Ok(())));
      talk.sent = u64::try_from(answer.len()).unwrap_or(0);
      return;
    }
    Verdict::Pool(pool) => pool,
  };
  let mut plugins = Vec::new();
  if let Some(gateway) = talk.gateway.as_ref().filter(|_| !passes.plugins.is_empty()) {
    let open = open_for_stream(&passes.plugins, &talk, &snapshot, gateway, stream.idle);
    let Some(opened) = Box::pin(open).await else {
      talk.status = StatusCode::INTERNAL_SERVER_ERROR;
      return;
    };
    plugins = opened;
  }
  let connected = connect(&mut talk, &snapshot, stream, &pool, asked).await;
  let Some((wire, _taken)) = connected else {
    return;
  };
  // It may live long, and must not keep an old config alive.
  drop(snapshot);
  let pace = |bytes| passes.limits.pace(bytes);
  let (idle, stop) = (stream.idle, ends.is_outdated());
  let carried = if plugins.is_empty() {
    carry(client, wire.stream, idle, pace, stop).await
  } else {
    let change = |by_client, bytes| change_bytes(&plugins, by_client, bytes);
    Box::pin(carry_changed(client, wire.stream, idle, pace, stop, change)).await
  };
  talk.received = carried.to_server;
  talk.sent = carried.to_client;
  talk.finished = matches!(carried.end, End::Done);
}

/// Goes from server to server until one takes the connection. Nothing of the client is lost,
/// because nothing of it was sent yet.
async fn connect(
  talk: &mut Talk,
  snapshot: &Snapshot,
  stream: &Stream,
  pool: &limentin_base::Name,
  asked: Option<StartTls>,
) -> Option<(Wire, Taken)> {
  let pool = snapshot.pools.get(pool)?;
  let (client, local) = (talk.between.client, talk.between.local);
  let first = pool
    .send_proxy_protocol()
    .map(|version| write_header(version, client, local))
    .unwrap_or_default();
  let start = Instant::now();
  let mut tried: Vec<SocketAddr> = Vec::new();
  loop {
    let taken = talk.take(pool, &tried).await?;
    let server = taken.server();
    tried.push(server.address);
    let to = To {
      address: address_of(server.address, stream, local),
      host: server.host,
      first: &first,
      purpose: Purpose::Stream(asked),
      client: Some(client),
    };
    match Box::pin(pool.dial().connect(to)).await {
      Ok(wire) => {
        taken.answered(StatusCode::OK);
        talk.server_time = Some(talk.started.elapsed());
        talk.status = StatusCode::OK;
        return Some((wire, taken));
      }
      Err(error) => {
        let why = format!("can't connect: {error}");
        talk.server_failed(&taken, StatusCode::BAD_GATEWAY, &why);
        if !may_try_again(pool, &tried, start) {
          return None;
        }
      }
    }
  }
}

/// Where a server listens for a client of this stream.
pub fn address_of(server: SocketAddr, stream: &Stream, local: SocketAddr) -> SocketAddr {
  let port = if stream.keep_port {
    local.port()
  } else {
    server.port()
  };
  SocketAddr::new(server.ip(), port)
}
