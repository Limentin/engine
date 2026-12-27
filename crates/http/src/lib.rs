//! What HTTP asks of a gateway between two connections.

mod ahead;
mod answers;
mod body;
mod buffer;
mod coding;
mod fitting;
mod grpc;
mod headers;
mod messages;
mod packer;
mod tunnel;
mod websocket;

pub use ahead::{Ahead, read_ahead};
pub use answers::{change_cookies, fix_location};
pub use body::{
  Body, Progress, TooLong, Untouched, full, hold, limit_idle, limit_size, slow_down, track,
};
pub use buffer::{Buffer, buffer};
pub use coding::{choose_coding, pack, unpack};
pub use fitting::{ChangeFields, Exchange, Fields, Fitting};
pub use grpc::{end_grpc_at, grpc_refusal, grpc_timeout, is_grpc};
pub use headers::{
  Forwarded, join_cookies, remove_connection_headers, set_forwarded_headers, take_out,
};
pub use messages::{Direction, Kind, carry_messages};
pub use packer::{After, Packer, Step, pack_all};
pub use tunnel::tunnel;
pub use websocket::{
  Asked, accept_websocket, ask_for_websocket, asks_for_websocket, carry_websocket, open_websocket,
};
