//! How requests get to the servers of a pool: over TCP, or over QUIC as long as that works.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::Request;
use http_body_util::BodyExt;
use limentin_base::Place;
use limentin_config::{Pool, PoolHttp3, Source};
use limentin_fastcgi::CallError as Script;
use limentin_http::{Body, full};
use limentin_quic::{CallError, Peers};
use limentin_tls::{BackendTls, Tls};
use limentin_upstream::{
  AskOtherwise, Asked, Asking, Backends, Dial, NoAnswer, OtherWay, SendError, Wires, open_quic,
};

use crate::scripts::Scripts;

/// Far more than an answer about health needs.
const LARGEST_ANSWER: usize = 4096;

/// The connections to the servers of one pool.
#[derive(Clone)]
pub struct Backend {
  pub tcp: Backends<Body>,
  /// The same for the lane.
  pub wires: Arc<Wires>,
  pub quic: Option<Arc<Quic>>,
  /// Instead of all others.
  pub scripts: Option<Arc<Scripts>>,
}

impl Backend {
  pub fn new(dial: Dial, quic: Option<Arc<Quic>>, scripts: Option<Arc<Scripts>>) -> Self {
    Self {
      wires: Wires::new(dial.clone()),
      tcp: Backends::new(dial),
      quic,
      scripts,
    }
  }

  /// Whether its connections can stay for a pool that connects like this.
  pub fn fits(&self, dial: &Dial) -> bool {
    self.tcp.fits(dial)
  }
}

/// The part that speaks HTTP/3.
pub struct Quic {
  pub peers: Peers,
  pub is_only_way: bool,
  /// What else it was made from.
  tls: Arc<BackendTls>,
  source: Source,
  timeout: Duration,
}

impl Quic {
  /// `known` stays if the config didn't change anything about its connections.
  pub fn of(pool: &Pool, tls: &Tls, known: Option<&Arc<Self>>) -> Option<Arc<Self>> {
    let timeout = pool.connect_timeout;
    let is_only_way = match pool.http3 {
      PoolHttp3::Off => return None,
      PoolHttp3::Preferred => false,
      PoolHttp3::Only => true,
    };
    let tls = tls.backend(&pool.name)?;
    let known = known.filter(|known| {
      known.is_only_way == is_only_way
        && known.source == pool.source
        && known.timeout == timeout
        && known.tls.is_like(tls)
    });
    if let Some(known) = known {
      return Some(Arc::clone(known));
    }
    let source = pool.source.clone();
    let open = move |address| open_quic(&source, address);
    Some(Arc::new(Self {
      peers: Peers::new(open, Arc::clone(tls), timeout, !is_only_way),
      is_only_way,
      tls: Arc::clone(tls),
      source: pool.source.clone(),
      timeout,
    }))
  }

  /// What health checks use.
  pub fn asker(self: &Arc<Self>) -> OtherWay {
    OtherWay {
      asker: Arc::clone(self) as Arc<dyn AskOtherwise>,
      is_only_way: self.is_only_way,
    }
  }
}

fn broken(error: impl std::fmt::Display) -> NoAnswer {
  NoAnswer::Broken(error.to_string())
}

impl AskOtherwise for Quic {
  fn ask<'a>(&'a self, address: Place, host: &'a str, request: Request<Bytes>) -> Asking<'a> {
    Box::pin(async move {
      let address = address.ip().ok_or_else(|| broken("it has no address"))?;
      let peer = self.peers.connect_to_check(address, host).await;
      let peer = peer.map_err(NoAnswer::NoConnection)?;
      let answer = peer.send(request.map(full), ()).await;
      let (head, mut body) = answer.map_err(broken)?.into_parts();
      let (mut whole, mut trailers) = (BytesMut::new(), None);
      while let Some(frame) = body.frame().await {
        match frame.map_err(broken)?.into_data() {
          Ok(piece) => whole.extend_from_slice(&piece),
          Err(frame) => trailers = frame.into_trailers().ok(),
        }
        if whole.len() > LARGEST_ANSWER {
          return Err(broken("the answer is too long"));
        }
      }
      Ok(Asked {
        head,
        body: whole.freeze(),
        trailers,
      })
    })
  }
}

/// Why a server gave no answer.
pub enum NoReply {
  Tcp(SendError),
  Quic(CallError),
  Script(Script),
  /// It has to be HTTP/3, and there is no connection.
  Unreachable(String),
}

impl NoReply {
  /// Whether it is certain that the server did nothing with the request.
  pub fn is_before_sending(&self) -> bool {
    match self {
      Self::Tcp(error) => error.is_before_sending(),
      Self::Quic(error) => matches!(error, CallError::Unsent(_) | CallError::Refused),
      Self::Script(error) => matches!(error, Script::Unsent(_)),
      Self::Unreachable(_) => true,
    }
  }

  /// Whether the server seems to be ill. A client must not be able to cause that.
  pub fn blames_server(&self) -> bool {
    match self {
      Self::Tcp(error) => error.blames_server(),
      Self::Quic(error) => matches!(error, CallError::Connection(_)),
      Self::Script(error) => matches!(error, Script::Unsent(_) | Script::Broken(_)),
      Self::Unreachable(_) => true,
    }
  }
}

impl std::fmt::Display for NoReply {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Tcp(error) => error.fmt(f),
      Self::Quic(error) => error.fmt(f),
      Self::Script(error) => error.fmt(f),
      Self::Unreachable(reason) => f.write_str(reason),
    }
  }
}
