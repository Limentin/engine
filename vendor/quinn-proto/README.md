# quinn-proto 0.11.19, with one change

A copy of the crate [quinn-proto](https://crates.io/crates/quinn-proto/0.11.19) (MIT or Apache 2.0),
the protocol QUIC without its network. The change is in `src/frame.rs` and marked with "Limentin":

- Padding is read at once. quinn-proto goes through it byte by byte, each as a frame of its own, and
  many clients fill the packet of a small request up to its full size.

The rest of what `../quinn/README.md` says about new versions counts here too.
