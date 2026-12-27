//! Requests to servers that speak `FastCGI`, such as the one of PHP.
//! <https://fastcgi-archives.github.io/FastCGI_Specification.html>

mod answer;
mod params;
mod record;
mod send;

pub use params::About;
pub use send::{Answer, CallError, Clients, Connect, Connecting, Wire};
