//! The way out: names, addresses that are closed, and the next proxy.

use std::io;
use std::net::SocketAddr;
use std::path::Path;

use bytes::Bytes;
use limentin_config::NextProxy;
use limentin_forward::{Allowed, Destination, Host, Refusal, ask_next, race, sign_in};
use limentin_upstream::{Dial, Purpose, Stream, To};
use tokio::time::timeout;

use crate::{Caller, Proxy};

/// The proxy that we ask.
pub struct Next {
  dial: Dial,
  /// Without the brackets of IPv6.
  host: String,
  port: u16,
  pub authorization: Option<String>,
}

impl Next {
  pub fn new(
    config: &NextProxy,
    dial: Dial,
    file: impl Fn(&Path) -> Option<Bytes>,
  ) -> Result<Self, String> {
    let authorization = config.sign_in.as_ref().map(|(user, path)| {
      let content = file(path).unwrap_or_default();
      let password = std::str::from_utf8(content.trim_ascii());
      let password = password.ok().filter(|password| !password.is_empty());
      let password = password.ok_or_else(|| format!("{}: no password in it", path.display()))?;
      Ok::<_, String>(sign_in(user, password))
    });
    let host = config.address.host();
    Ok(Self {
      dial,
      host: host.trim_matches(['[', ']']).to_owned(),
      port: config.address.port_u16().unwrap_or(0),
      authorization: authorization.transpose()?,
    })
  }
}

impl Next {
  pub async fn addresses(&self, proxy: &Proxy) -> Result<Vec<SocketAddr>, Refusal> {
    let found = proxy.look_up(&self.host, self.port).await;
    found.map_err(|_| Refusal::Unreachable)
  }
}

impl Proxy {
  /// The next proxy, if this goes there.
  pub(crate) fn next_for(&self, allowed: &Allowed<'_>) -> Option<&Next> {
    self.next.as_ref().filter(|_| !allowed.is_direct())
  }

  async fn look_up(&self, name: &str, port: u16) -> Result<Vec<SocketAddr>, Refusal> {
    let found = self.kept.names.look_up(name, port);
    let found = timeout(self.direct.timeout, found).await;
    found.map_err(|_| Refusal::Name)?
  }

  /// The addresses of a destination that aren't closed. A name leads wherever its owner wants, so
  /// they are checked after the DNS answer, and nobody asks a second time.
  pub(crate) async fn addresses(
    &self,
    to: &Destination,
    allowed: &Allowed<'_>,
    caller: &Caller,
  ) -> Result<Vec<SocketAddr>, Refusal> {
    let mut found = match &to.host {
      Host::Address(address) => vec![SocketAddr::new(*address, to.port)],
      Host::Name(name) => self.look_up(name, to.port).await?,
    };
    let is_ours = |address: &SocketAddr| {
      self.config.transparent.is_none()
        && (*address == caller.local || self.config.listen.contains(address))
    };
    found.retain(|address| allowed.may_reach(address.ip().to_canonical()) && !is_ours(address));
    if found.is_empty() {
      return Err(Refusal::Private);
    }
    Ok(found)
  }

  /// A connection to the first of these addresses that answers.
  pub(crate) async fn connect(
    &self,
    addresses: &[SocketAddr],
  ) -> Result<(Stream, SocketAddr), Refusal> {
    connect(&self.direct, "", addresses).await
  }

  pub(crate) async fn connect_to_next(&self, next: &Next) -> Result<(Stream, SocketAddr), Refusal> {
    let addresses = next.addresses(self).await?;
    connect(&next.dial, &next.host, &addresses).await
  }

  /// A way for bytes, whoever makes it.
  pub(crate) async fn reach(
    &self,
    to: &Destination,
    allowed: &Allowed<'_>,
    caller: &Caller,
  ) -> Result<(Stream, SocketAddr), Refusal> {
    let Some(next) = self.next_for(allowed) else {
      let addresses = self.addresses(to, allowed, caller).await?;
      return self.connect(&addresses).await;
    };
    let (mut stream, address) = self.connect_to_next(next).await?;
    // It has to connect too, so it gets more time than one connection.
    let asked = ask_next(&mut stream, to, next.authorization.as_deref());
    let asked = timeout(self.direct.timeout * 2, asked).await;
    asked.map_err(|_| Refusal::Timeout)??;
    Ok((stream, address))
  }
}

async fn connect(
  dial: &Dial,
  host: &str,
  addresses: &[SocketAddr],
) -> Result<(Stream, SocketAddr), Refusal> {
  let connect = |address: SocketAddr| async move {
    let to = To {
      address: address.into(),
      host,
      first: b"",
      purpose: Purpose::Stream(None),
      client: None,
    };
    dial.connect(to).await.map(|wire| wire.stream)
  };
  let connected = race(addresses, connect).await;
  connected.map_err(|error| match error.kind() {
    io::ErrorKind::TimedOut => Refusal::Timeout,
    _ => Refusal::Unreachable,
  })
}
