//! HTTP/3 over QUIC. The libraries for both stay in here: nobody outside sees their types.

mod body;
mod carry;
mod client;
mod clients;
mod connection;
mod elsewhere;
mod endpoint;
mod id;
mod peek;
mod peers;
mod qpack;
mod reading;
mod reply;
mod requests;
mod serve;
mod session;
mod shared;
mod stream;
mod trace;
mod transport;
mod varint;

pub use body::{Body, BoxError};
pub use carry::{Meter, SessionEnd, SessionLimits, SessionNumbers, carry};
pub use client::{CallError, Opened, Peer, Way};
pub use clients::{Clients, Counted, Recent, Verdict, judge};
pub use connection::{Connection, Facts, Numbers};
pub use elsewhere::{Elsewhere, Moved, Ports};
pub use endpoint::{Attempt, DatagramsFor, Endpoint, Knock, Terms, most_sockets};
pub use peers::{Lease, PeerNumbers, Peers};
pub use reply::Silence;
pub use serve::{Early, Limits};
pub use session::{Offer, Session, TunnelDatagrams, WantsUdp};
pub use shared::{Stranger, Strangers};
pub use stream::Stream;
pub use trace::Traces;
#[cfg(fuzzing)]
pub use {
  reading::{Ended, Source, try_request},
  requests::try_aside,
};
