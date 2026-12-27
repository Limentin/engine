//! What a gateway says about itself: its status for people, and its numbers for Prometheus. Every
//! part counts for itself, and this crate only reads.

mod dns;
mod metrics;
mod page;
mod status;
mod view;

pub use metrics::{Metrics, Text};
pub use status::{
  CertificateStatus, FilterStatus, SignInStatus, Status, TlsStatus, VirtualServerStatus,
};
pub use view::{Http3Counts, SessionTotals, View};
