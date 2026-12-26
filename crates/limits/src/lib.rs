//! What each client, or whatever a config tells apart, has done and may still do.

mod counter;
mod keys;
mod limiter;

pub use counter::Counters;
pub use limiter::{Limiters, Pass, Refused, Speed};
