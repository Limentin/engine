//! Requests and answers as HTTP/2 and HTTP/3 have them. The two pack them in different ways, but
//! what is in them and what is forbidden is the same.

mod answer;
mod fields;
mod head;
pub mod huffman;

pub use answer::{BoxError, ToClient, answer};
pub use fields::{EXTRA, Fields};
pub use head::{Head, Malformed, WantsWebSocket, clean_trailers, trailers};
