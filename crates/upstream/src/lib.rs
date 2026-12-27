//! The backends: pools of servers, how healthy they are, who gets the next request, and the
//! connections to them.

mod agent;
mod balance;
mod check;
mod dial;
mod dns;
mod hash;
mod member;
mod pool;
mod pools;
mod protect;
mod send;
mod socket;
mod sticky;
mod vitals;
mod wires;

pub use dial::{AskOtherwise, Asked, Asking, Dial, NoAnswer, OtherWay, Purpose, Stream, To, Wire};
pub use hash::noted_hash_key;
pub use pool::{
  Ask, LastTrouble, NoServer, Pool, PoolStatus, Scores, ServerStatus, Taken, TlsStatus,
};
pub use pools::Pools;
pub use send::{Answer, Backends, SendError, Server, shape_http2};
pub use socket::open_quic;
pub use sticky::StickyNews;
pub use wires::Wires;
