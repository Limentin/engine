//! Who the client is when other proxies stand between it and the gateway.

mod end_tls;
mod forwarded;
mod proxy_protocol;
mod tls_facts;

pub use end_tls::end_tls;
pub use forwarded::{Client, is_trusted, resolve};
pub use proxy_protocol::{HeaderError, Named, read_header, write_header, write_udp_header};
pub use tls_facts::{TlsFacts, certificate_header};
