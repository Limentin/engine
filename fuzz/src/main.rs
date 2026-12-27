//! Throws made-up bytes at everything that reads what strangers send.
//!
//! No input may stop the gateway, and none may be understood in two ways. `run.sh` starts it, and
//! `LIMENTIN_FUZZ` says at what.

#![no_main]

mod pieces;
mod targets;

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;

static TARGET: LazyLock<targets::Target> = LazyLock::new(|| {
  let name = std::env::var("LIMENTIN_FUZZ").unwrap_or_default();
  let known = targets::ALL.iter().find(|(known, _)| *known == name);
  let names: Vec<&str> = targets::ALL.iter().map(|(name, _)| *name).collect();
  known
    .map(|(_, target)| *target)
    .unwrap_or_else(|| panic!("LIMENTIN_FUZZ is one of {names:?}"))
});

fuzz_target!(|bytes: &[u8]| TARGET(bytes));
