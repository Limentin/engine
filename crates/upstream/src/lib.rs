//! The backends: pools of servers, how healthy they are, who gets the next request, and the
//! connections to them.

mod balance;
mod check;
mod member;
mod pool;
mod pools;
mod send;
mod sticky;
mod vitals;

pub use pool::{Ask, NoServer, Pool, PoolStatus, ServerStatus, Taken};
pub use pools::Pools;
pub use send::{Backends, SendError};
