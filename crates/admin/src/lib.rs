//! The config API: what the gateway is doing, and every way to change its config while it runs.
//! It listens on a socket in the file system, for the user that runs the gateway.

mod changes;
mod client;
mod console;
mod edit;
mod handover;
mod look;
mod parts;
mod server;
mod show;
mod versions;
mod words;

pub use client::call;
pub use console::{show, usual_socket};
pub use server::{Opened, open, open_after};
pub use versions::Admin;
pub use words::in_words;
