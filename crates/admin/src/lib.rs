//! The config API: what the gateway is doing, and every way to change its config while it runs.
//! It listens on a socket in the file system, for the user that runs the gateway.

mod client;
mod edit;
mod look;
mod server;
mod show;
mod versions;

pub use client::call;
pub use server::open;
pub use versions::Admin;
