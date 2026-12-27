//! Connections and datagrams that the gateway passes on without knowing what they say: whom a TLS
//! client wants to reach, bytes in both directions, and the sessions of UDP.

mod carry;
mod change;
mod datagram;
mod hello;
mod open;
mod rewind;
mod sessions;
mod sockets;
mod start;

pub use carry::{Carried, End, carry};
pub use change::carry_changed;
pub use datagram::{Datagram, Gathered, Lent, Room, Socket};
pub use hello::{Hello, HelloError, read_hello};
pub use open::{open_quic, open_tcp, open_udp};
pub use rewind::Rewind;
pub use sessions::{Sessions, WAITING};
pub use sockets::{Place, Purpose, Sockets, is_of_use, left_out};
pub use start::{StartError, Started, wait_for_tls};
