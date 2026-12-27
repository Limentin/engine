//! TCP connections that aren't about HTTP: which stream takes them, and their way to a server and
//! back.

use limentin_base::Place;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use http::StatusCode;
use limentin_client::{end_tls, write_header};
use limentin_config::{Limits, Protocol, StartTls, Stream};
use limentin_rules::select_stream;
use limentin_stream::{End, Rewind, Started, carry, carry_changed, read_hello, wait_for_tls};
use limentin_upstream::{Purpose, Taken, To, Wire};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::dns::{self, Client, Here};
use crate::talk::{Between, Talk, Verdict, may_try_again};
use crate::{House, Rooms, change_bytes};

/// What an address without HTTP makes of a connection.
pub enum Door {
  /// It is taken care of.
  Done,
  /// No stream wants it, but a virtual server is here too.
  Http(Rewind<TcpStream>),
}

/// Lets in a connection to an address with streams. It has to end when `outdated` is ready.
///
/// # Errors
/// When the client is refused before any stream has it.
pub async fn let_in(
  mut client: TcpStream,
  between: Between,
  outdated: impl Future<Output = ()> + Send,
  rooms: Arc<dyn Rooms>,
  house: Arc<dyn House>,
) -> Result<Door, String> {
  let address = between.listen;
  let limits = rooms.config().limits.clone();
  let has_tls = rooms.tls().get(address).is_some();
  let here = || rooms.config().streams_at(Protocol::Tcp, address);
  let start = here().next().and_then(|stream| stream.start_tls);
  let is_passed = here().any(|stream| stream.pass_tls);
  if !has_tls && !is_passed {
    let streams = &rooms.config().streams;
    let stream = select_stream(streams, Protocol::Tcp, address, None);
    let stream = stream.ok_or("no stream is here")?.clone();
    let mut talk = Talk::new(Some(house), &stream, between);
    let Some(_inside) = talk.enter(&*rooms, &stream) else {
      return Ok(Door::Done);
    };
    run(client, talk, outdated, rooms, &stream, &limits, None).await;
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
  let streams = &rooms.config().streams;
  let host = hello.host.as_deref();
  let Some(stream) = select_stream(streams, Protocol::Tcp, address, host) else {
    let mut servers = rooms.config().virtual_servers.iter();
    if servers.any(|server| server.enabled && server.listen.contains(&address)) {
      return Ok(Door::Http(client));
    }
    return Err(format!("no stream is for {}", host.unwrap_or("no host")));
  };
  let stream = stream.clone();
  let mut talk = Talk::new(Some(house), &stream, between);
  talk.hello = Some(hello);
  // Before the handshake, which costs more than all the rest.
  let Some(_inside) = talk.enter(&*rooms, &stream) else {
    return Ok(Door::Done);
  };
  if stream.pass_tls {
    run(client, talk, outdated, rooms, &stream, &limits, asked).await;
    return Ok(Door::Done);
  }
  end(client, talk, outdated, rooms, &stream, &limits).await?;
  Ok(Door::Done)
}

/// The gateway speaks TLS with the client, and the server gets what was inside.
async fn end(
  client: Rewind<TcpStream>,
  mut talk: Talk,
  outdated: impl Future<Output = ()> + Send,
  rooms: Arc<dyn Rooms>,
  stream: &Stream,
  limits: &Limits,
) -> Result<(), String> {
  let config = rooms.tls().for_stream(&stream.name, talk.between.listen);
  let listener = rooms.tls().get(talk.between.listen);
  let (config, listener) = config.zip(listener).ok_or("nobody can end TLS here")?;
  let ended = end_tls(client, Arc::clone(config), listener, limits.header_timeout);
  let (client, facts) = Box::pin(ended).await?;
  talk.tls = Some(facts);
  run(client, talk, outdated, rooms, stream, limits, None).await;
  Ok(())
}

/// From the rules to the end of the connection.
async fn run<S>(
  mut client: S,
  mut talk: Talk,
  outdated: impl Future<Output = ()> + Send,
  rooms: Arc<dyn Rooms>,
  stream: &Stream,
  limits: &Limits,
  asked: Option<StartTls>,
) where
  S: AsyncRead + AsyncWrite + Unpin + Send,
{
  if stream.dns {
    // From here on, each question speaks for itself.
    let here = Here::find(&rooms, &stream.name, stream.protocol);
    let Some((here, house)) = here.zip(talk.house.take()) else {
      return;
    };
    drop(rooms);
    let about = Client {
      between: talk.between.clone(),
      tls: talk.tls.take(),
      is_datagram: false,
    };
    return Box::pin(dns::serve(client, about, here, house, outdated)).await;
  }
  let (verdict, passes) = talk.decide(&*rooms, stream);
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
  if !passes.plugins.is_empty() {
    let open = rooms.open_plugins(&passes.plugins, &talk, stream.idle);
    let Some(opened) = open.await else {
      talk.status = StatusCode::INTERNAL_SERVER_ERROR;
      return;
    };
    plugins = opened;
  }
  let connected = connect(&mut talk, &*rooms, stream, &pool, asked).await;
  let Some((wire, _taken)) = connected else {
    return;
  };
  // It may live long, and must not keep an old config alive.
  drop(rooms);
  let pace = |bytes| passes.limits.pace(bytes);
  let (idle, stop) = (stream.idle, outdated);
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
  rooms: &dyn Rooms,
  stream: &Stream,
  pool: &limentin_base::Name,
  asked: Option<StartTls>,
) -> Option<(Wire, Taken)> {
  let pool = rooms.pools().get(pool)?;
  let (client, local) = (talk.between.client, talk.between.local);
  let first = pool
    .send_proxy_protocol()
    .map(|version| write_header(version, client, local))
    .unwrap_or_default();
  let hash = talk.hash_key(pool, rooms);
  let start = Instant::now();
  let mut tried: Vec<Place> = Vec::new();
  loop {
    let taken = talk.take(pool, &tried, hash.as_deref()).await?;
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
pub fn address_of(server: Place, stream: &Stream, local: SocketAddr) -> Place {
  match server {
    Place::Ip(address) if stream.keep_port => SocketAddr::new(address.ip(), local.port()).into(),
    other => other,
  }
}
