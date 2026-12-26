//! The open addresses of this process. It can give them to the next one, so that no client finds
//! them closed while the program is replaced.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Mutex, MutexGuard, PoisonError};

use limentin_config::{Listener, UdpListener};
use tokio::net::{TcpListener, UdpSocket};

use crate::{Socket, open_quic, open_tcp, open_udp};

/// What an address is for. The same one can be open for several.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Purpose {
  Tcp,
  Udp,
  Quic,
  Calls,
  Metrics,
}

impl Purpose {
  const ALL: [(Self, &'static str); 5] = [
    (Self::Tcp, "tcp"),
    (Self::Udp, "udp"),
    (Self::Quic, "quic"),
    (Self::Calls, "calls"),
    (Self::Metrics, "metrics"),
  ];

  #[must_use]
  pub fn name(self) -> &'static str {
    let mut all = Self::ALL.iter();
    all
      .find(|(one, _)| *one == self)
      .map_or("", |(_, name)| name)
  }

  #[must_use]
  pub fn of(name: &str) -> Option<Self> {
    let mut all = Self::ALL.iter();
    all.find(|(_, its)| *its == name).map(|(one, _)| *one)
  }
}

/// An address as it stands in the config.
pub type Place = (Purpose, SocketAddr);

#[derive(Default)]
pub struct Sockets {
  /// From the process before, until somebody needs them.
  given: Mutex<HashMap<Place, OwnedFd>>,
  /// Second handles. The address stays open as long as one of them is here.
  open: Mutex<HashMap<Place, OwnedFd>>,
  /// Addresses that another gateway may have now.
  moving: Mutex<HashSet<IpAddr>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Sockets {
  #[must_use]
  pub fn given(all: HashMap<Place, OwnedFd>) -> Self {
    Self {
      given: Mutex::new(all),
      ..Self::default()
    }
  }

  /// These can be opened although they aren't here.
  pub fn may_be_elsewhere(&self, moving: HashSet<IpAddr>) {
    *lock(&self.moving) = moving;
  }

  fn is_moving(&self, address: SocketAddr) -> bool {
    lock(&self.moving).contains(&address.ip())
  }

  fn take(&self, place: Place) -> Option<OwnedFd> {
    lock(&self.given).remove(&place)
  }

  fn keep(&self, place: Place, socket: &impl AsFd) -> io::Result<()> {
    let second = socket.as_fd().try_clone_to_owned()?;
    lock(&self.open).insert(place, second);
    Ok(())
  }

  /// # Errors
  /// Like [`open_tcp`].
  pub fn tcp(&self, options: &Listener) -> io::Result<TcpListener> {
    let place = (Purpose::Tcp, options.address);
    let listener = match self.take(place) {
      Some(given) => TcpListener::from_std(given.into())?,
      None => open_tcp(options, self.is_moving(options.address))?,
    };
    self.keep(place, &listener)?;
    Ok(listener)
  }

  /// `purpose` is [`Purpose::Udp`] or [`Purpose::Calls`].
  ///
  /// # Errors
  /// Like [`open_udp`].
  pub fn udp(&self, purpose: Purpose, options: &UdpListener) -> io::Result<Socket> {
    let place = (purpose, options.address);
    let socket = match self.take(place) {
      Some(given) => Socket::new(UdpSocket::from_std(given.into())?)?,
      None => open_udp(options, self.is_moving(options.address))?,
    };
    self.keep(place, &socket)?;
    Ok(socket)
  }

  /// # Errors
  /// Like [`open_quic`].
  pub fn quic(&self, options: &Listener, port: u16) -> io::Result<std::net::UdpSocket> {
    let place = (Purpose::Quic, options.address);
    let socket = match self.take(place) {
      Some(given) => given.into(),
      None => open_quic(options, port, self.is_moving(options.address))?,
    };
    self.keep(place, &socket)?;
    Ok(socket)
  }

  /// # Errors
  /// When the address isn't free.
  pub async fn metrics(&self, address: SocketAddr) -> io::Result<TcpListener> {
    let place = (Purpose::Metrics, address);
    let listener = match self.take(place) {
      Some(given) => TcpListener::from_std(given.into())?,
      None => TcpListener::bind(address).await?,
    };
    self.keep(place, &listener)?;
    Ok(listener)
  }

  /// Closes what the config doesn't name any more, also what the process before had.
  pub fn keep_only(&self, stays: impl Fn(Place) -> bool) {
    lock(&self.given).clear();
    lock(&self.open).retain(|place, _| stays(*place));
  }

  /// Handles for the next process.
  ///
  /// # Errors
  /// When the system has no more of them.
  pub fn all(&self) -> io::Result<Vec<(Place, OwnedFd)>> {
    let open = lock(&self.open);
    let all = open.iter();
    all
      .map(|(place, socket)| Ok((*place, socket.try_clone()?)))
      .collect()
  }
}

#[cfg(test)]
mod tests {
  use std::net::TcpStream;

  use super::*;

  #[tokio::test]
  async fn an_address_goes_to_the_next_process_without_a_pause() {
    let address: SocketAddr = "127.0.0.1:0".parse().expect("an address");
    let (first, place) = (Sockets::default(), (Purpose::Metrics, address));
    let listener = first.metrics(address).await.expect("an address");
    let local = listener.local_addr().expect("an address");
    let given = first.all().expect("handles").into_iter().collect();
    let next = Sockets::given(given);
    drop(listener);
    first.keep_only(|_| false);
    // A client who comes now waits for the next one.
    let _client = TcpStream::connect(local).expect("a connection");
    let listener = next.metrics(address).await.expect("the same address");
    assert_eq!(listener.local_addr().expect("an address"), local);
    listener.accept().await.expect("the client");
    next.keep_only(|one| one == place);
    drop(listener);
    TcpStream::connect(local).expect("it is still open");
    next.keep_only(|_| false);
    TcpStream::connect(local).expect_err("nobody has it now");
  }

  #[test]
  fn purposes_have_names() {
    for (purpose, name) in Purpose::ALL {
      assert_eq!(Purpose::of(purpose.name()), Some(purpose), "{name}");
    }
    assert_eq!(Purpose::of("other"), None);
  }
}
