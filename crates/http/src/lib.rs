//! What HTTP asks of a gateway between two connections.

mod body;
mod headers;

pub use body::{Body, Progress, limit_idle, track};
pub use headers::{remove_connection_headers, set_forwarded_headers};
