//! The backends: pools of servers, how healthy they are, who gets the next request, and the
//! connections to them.

mod agent;
mod balance;
mod check;
mod dial;
mod dns;
mod member;
mod pool;
mod pools;
mod protect;
mod send;
mod socket;
mod sticky;
mod vitals;

pub use dial::{Dial, Purpose, Stream, To, Wire};
pub use pool::{Ask, NoServer, Pool, PoolStatus, ServerStatus, Taken, TlsStatus};
pub use pools::Pools;
pub use send::{Answer, Backends, SendError, Server};
