# quinn 0.11.12, with three changes

A copy of the crate [quinn](https://crates.io/crates/quinn/0.11.12) (MIT or Apache 2.0), which moves
the packets of QUIC. The protocol itself is in `quinn-proto`, which isn't changed and comes from
crates.io. All changes are in `src/connection.rs` and marked with "Limentin":

- `MAX_TRANSMIT_SEGMENTS` is 45 instead of 10: how many packets the system gets in one call.
- `MAX_TRANSMIT_DATAGRAMS` is 90 instead of 20: how many a connection sends before others have their
  turn.
- The memory for them goes back when there is nothing more to send, because it is larger now.

With them, an answer of 100 KB over HTTP/3 costs a third less time. quinn has no setting for it.
Without the copy (`[patch.crates-io]` in the `Cargo.toml` of the workspace), everything works too, only
slower.

**When there is a new version of quinn:** take `src`, `build.rs` and `Cargo.toml` from it, make the three
changes again, and leave out what only its own tests need. The weekly look for known flaws doesn't
see a copy, so follow the [releases of quinn](https://github.com/quinn-rs/quinn/releases).
