//! The config API: what the gateway is doing, and every way to change its config while it runs.
//! It listens on a socket in the file system, for the user that runs the gateway.

mod changes;
mod client;
mod edit;
mod handover;
mod look;
mod server;
mod show;
mod versions;

pub use client::call;
pub use server::{Opened, open, open_after};
pub use versions::Admin;
