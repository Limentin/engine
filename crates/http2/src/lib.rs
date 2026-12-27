//! HTTP/2 for clients, written for a gateway: one task for a connection and all its requests, and
//! as little copying and as few calls of the system as possible. What it has to do is in RFC 9113,
//! and RFC 7541 says how heads are written.

mod connection;
mod frame;
mod hpack;
mod reading;
mod state;
mod stream;

pub use connection::{Limits, serve};
pub use stream::{Body, Stream};
