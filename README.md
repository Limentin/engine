# Engine

Limentin, the gateway: one Rust workspace of small crates, and one program, `limentin`. Step 1 works: an HTTP/1 proxy that chooses a pool by host and path. No TLS, HTTP/2, WebSocket or health checks yet.

```bash
./check.sh                    # everything that must pass before a push
cargo run -- check examples/api-and-ui.toml   # is this config good?
cargo run -- run examples/api-and-ui.toml
./demos/step-1.sh             # two backends, the gateway and four requests
```

`CLAUDE.md` explains the crates and the code rules.
