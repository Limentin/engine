# Engine

Limentin, the gateway: one Rust workspace of small crates, and one program, `limentin`. Steps 1 and 2 work: an HTTP/1 proxy with virtual servers, pools, health checks, retries, sticky clients, reload and a config API. No TLS, HTTP/2 or WebSocket yet.

```bash
./check.sh                    # everything that must pass before a push
cargo run -- check examples/api-and-ui.toml   # is this config good?
cargo run -- run examples/api-and-ui.toml
cargo run -- status /tmp/limentin-shop.sock   # with examples/pools.toml running
./demos/step-1.sh             # two backends, the gateway and four requests
python3 demos/step_2.py       # servers die, drain and get replaced under load, 100 reloads
```

`CLAUDE.md` explains the crates and the code rules.
