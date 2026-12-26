# Engine

Limentin, the gateway: one Rust workspace of small crates, and one program, `limentin`. Steps 1 to 10 work: virtual servers, pools, health checks, retries, sticky clients, reload, a config API, TLS with automatic certificates and post-quantum keys, HTTP/2, HTTP/3 to clients and servers, WebTransport, WebRTC, WebSocket and gRPC, rules, limits, compression, logs, metrics and traces, TCP and UDP for everything that isn't HTTP, and plugins in a sandbox. In a Kubernetes cluster, the repository `kubernetes` runs it. The repository `plugins` has the kit to write plugins, and the first ones.

```bash
./check.sh                    # everything that must pass before a push
cargo run -- check examples/api-and-ui.toml   # is this config good?
cargo run -- run examples/api-and-ui.toml
cargo run -- status /tmp/limentin-shop.sock   # with examples/pools.toml running
cargo run -- explain /tmp/limentin-shop.sock http://shop.test/old/x   # with examples/rules.toml running
./demos/step-1.sh             # two backends, the gateway and four requests
python3 demos/step_2.py       # servers die, drain and get replaced under load, 100 reloads
python3 demos/step_4.py       # rules, limits, an overloaded backend, and logs that add up
python3 demos/step_5.py       # PostgreSQL and DNS go on while a server of each stops
python3 demos/step_6.py       # a browser moves to HTTP/3, a download goes on in another network
python3 demos/step_7.py       # a browser has a WebTransport session that survives a reload
python3 demos/step_8.py       # a browser has calls with two media servers over a bad network
python3 demos/step_10.py      # plugins loop, crash and get replaced while clients go on
python3 comparison/compare.py  # the same answers as NGINX for the same requests
python3 demos/step_3b.py      # certificates that a quantum computer can't fake
python3 demos/step_3.py       # chats and gRPC calls go on while the certificate is replaced
```

`CLAUDE.md` explains the crates and the code rules.
