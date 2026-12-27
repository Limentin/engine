//! The open addresses of this process. It can give them to the next one, so that no client finds
//! them closed while the program is replaced.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Mutex, MutexGuard, PoisonError};

use limentin_config::{Config, Listener, UdpListener};
use nix::errno::Errno;
use socket2::{Domain, Type};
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
  given: Mutex<HashMap<Place, Vec<OwnedFd>>>,
  /// Second handles. The address stays open as long as one of them is here.
  open: Mutex<HashMap<Place, Vec<OwnedFd>>>,
  /// Addresses that another gateway may have now.
  moving: Mutex<HashSet<IpAddr>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Sockets {
  #[must_use]
  pub fn given(all: impl IntoIterator<Item = (Place, OwnedFd)>) -> Self {
    let mut given: HashMap<Place, Vec<OwnedFd>> = HashMap::new();
    for (place, socket) in all {
      given.entry(place).or_default().push(socket);
    }
    Self {
      given: Mutex::new(given),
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
    self.take_all(place).into_iter().next()
  }

  fn take_all(&self, place: Place) -> Vec<OwnedFd> {
    lock(&self.given).remove(&place).unwrap_or_default()
  }

  fn keep(&self, place: Place, socket: &impl AsFd) -> io::Result<()> {
    self.keep_all(place, std::slice::from_ref(socket))
  }

  fn keep_all(&self, place: Place, sockets: &[impl AsFd]) -> io::Result<()> {
    let seconds = sockets.iter();
    let seconds = seconds.map(|socket| socket.as_fd().try_clone_to_owned());
    let seconds = seconds.collect::<io::Result<_>>()?;
    lock(&self.open).insert(place, seconds);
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

  /// At least one, and up to `most` new ones.
  ///
  /// # Errors
  /// Like [`open_quic`].
  pub fn quic(
    &self,
    options: &Listener,
    port: u16,
    most: usize,
  ) -> io::Result<Vec<std::net::UdpSocket>> {
    let place = (Purpose::Quic, options.address);
    // The system goes on to share the clients out between all that were there before.
    let given = self.take_all(place);
    let sockets = if given.is_empty() {
      open_quic(options, port, self.is_moving(options.address), most)?
    } else {
      given.into_iter().map(Into::into).collect()
    };
    self.keep_all(place, &sockets)?;
    Ok(sockets)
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
    let all = all.flat_map(|(place, sockets)| sockets.iter().map(move |socket| (place, socket)));
    all
      .map(|(place, socket)| Ok((*place, socket.try_clone()?)))
      .collect()
  }
}

/// Whether it makes sense to open this address. Many configs name `[::]` to be complete, and on a
/// computer without IPv6 nobody can come in there. Any other address of IPv6 is a mistake then.
#[must_use]
pub fn is_of_use(address: SocketAddr) -> bool {
  !is_any_ipv6(address) || has_ipv6()
}

/// Tells which addresses of the config stay closed for that reason.
#[must_use]
pub fn left_out(config: &Config) -> Option<String> {
  let tcp = config.listeners.iter().map(|one| one.address);
  let udp = config.udp_listeners.iter().map(|one| one.address);
  let all: BTreeSet<SocketAddr> = tcp.chain(udp).filter(|one| is_any_ipv6(*one)).collect();
  if all.is_empty() || has_ipv6() {
    return None;
  }
  let all: Vec<String> = all.iter().map(SocketAddr::to_string).collect();
  Some(format!(
    "this computer has no IPv6, so {} can't be opened and is left out",
    all.join(", ")
  ))
}

fn is_any_ipv6(address: SocketAddr) -> bool {
  address.is_ipv6() && address.ip().is_unspecified()
}

fn has_ipv6() -> bool {
  let tried = socket2::Socket::new(Domain::IPV6, Type::DGRAM, None);
  let error = tried.err().and_then(|error| error.raw_os_error());
  error != Some(Errno::EAFNOSUPPORT as i32)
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
    let next = Sockets::given(first.all().expect("handles"));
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
  fn only_the_general_address_of_ipv6_can_be_left_out() {
    let of = |text: &str| is_of_use(text.parse().expect("an address"));
    assert!(of("0.0.0.0:80") && of("[::1]:80") && of("10.0.0.1:80"));
    assert_eq!(of("[::]:80"), has_ipv6());
    let config = "[[virtual_servers]]\nname = 'a'\nlisten = ['0.0.0.0:80', '[::]:80']\n\
                  routes = [{ path = '/', rules = [{ answer = { text = 'a' } }] }]";
    let config = Config::parse(config).expect("a good config");
    match left_out(&config) {
      Some(note) => assert!(!has_ipv6() && note.contains("so [::]:80 can't"), "{note}"),
      None => assert!(has_ipv6()),
    }
  }

  #[test]
  fn purposes_have_names() {
    for (purpose, name) in Purpose::ALL {
      assert_eq!(Purpose::of(purpose.name()), Some(purpose), "{name}");
    }
    assert_eq!(Purpose::of("other"), None);
  }
}
