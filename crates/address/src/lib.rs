//! Addresses that several gateways share: one of them has each, and when it is gone, the next one
//! takes it. Who that is, all of them work out from what they told each other.

mod keep;
#[cfg(target_os = "linux")]
mod linux;
mod turn;

pub use keep::Keeper;
pub use turn::{Claim, has_it};

/// What the system has to do. Only Linux can.
#[cfg(not(target_os = "linux"))]
mod linux {
  use std::io;
  use std::time::Duration;

  use limentin_config::SharedAddress;

  fn no<T>() -> io::Result<T> {
    Err(io::Error::other("only Linux can move addresses"))
  }

  pub fn take(_: &SharedAddress, _: Duration) -> io::Result<()> {
    no()
  }

  pub fn give_back(_: &SharedAddress) -> io::Result<()> {
    no()
  }

  pub fn announce(_: &SharedAddress) -> io::Result<()> {
    no()
  }
}
