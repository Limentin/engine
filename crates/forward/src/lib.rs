//! What a forward proxy needs to know: where a client wants to go, whether it may, and the words of
//! the protocols for it. Whoever uses it opens the connections.

mod allowed;
mod capsule;
mod destination;
mod dial;
mod next;
mod refusal;
mod socks;
mod traffic;

pub use allowed::{Allowed, find};
pub use capsule::{Capsules, TooLong, put_payload, read_payload, wrap};
pub use destination::{Destination, Host, read_udp_path};
pub use dial::{Names, race};
pub use next::{ask_next, sign_in};
pub use refusal::Refusal;
pub use socks::{Asked, SocksAnswer, answer, greet, read_request, welcome};
pub use traffic::{DestinationNumbers, Flow, Traffic};
