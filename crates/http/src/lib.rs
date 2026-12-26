//! What HTTP asks of a gateway between two connections.

mod body;
mod grpc;
mod headers;
mod websocket;

pub use body::{Body, Progress, Untouched, hold, limit_idle, track};
pub use grpc::{end_grpc_at, grpc_refusal, grpc_timeout, is_grpc};
pub use headers::{Forwarded, join_cookies, remove_connection_headers, set_forwarded_headers};
pub use websocket::{
  Asked, accept_websocket, ask_for_websocket, asks_for_websocket, carry_websocket,
};
