# Engine

Limentin, the gateway: one Rust workspace of small crates, and one program, `limentin`. Steps 1 to 16 and 18 to 20 work: virtual servers, pools, health checks, retries, sticky clients, reload, a config API, TLS with automatic certificates and post-quantum keys, HTTP/2, HTTP/3 to clients and servers, WebTransport, WebRTC, WebSocket and gRPC, rules, limits, compression, logs, metrics and traces, TCP and UDP for everything that isn't HTTP, plugins in a sandbox, a cache, files from disk, sign-in with an identity provider, tokens, keys and signed links, a filter for attacks and bots, a forward proxy for the way out, connected devices with MQTT, routing to AI models with budgets, several gateways that work as one, with program upgrades that lose no request, and DNS that sends clients to a site that works. In a Kubernetes cluster, the repository `kubernetes` runs it. The repository `plugins` has the kit to write plugins, and the first ones.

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
python3 demos/step_11.py      # 1,000 clients want one expired page, and the backend gets one request
python3 demos/step_12.py      # an application gets a sign-in, and expired or stolen tokens are refused
python3 demos/step_13.py      # an application with a hole gets a filter, which first watches and then blocks
python3 demos/step_14.py      # cargo and a browser reach only listed sites through the gateway
sudo demos/step_14_transparent.sh  # the same for clients that know nothing of it, on Linux
python3 demos/step_15.py      # 10,000 devices and two brokers, and one broker is drained
python3 demos/step_16.py      # two model servers and an outside provider, and nobody notices who stops
python3 demos/step_18.py      # one of two gateways dies, and visitors keep their servers
python3 demos/step_19.py      # the servers of one of two sites die, and DNS sends clients to the other
python3 demos/step_20.py      # a site with PHP moves here from NGINX, and a mistake on the way is found
sudo demos/moving_address.py  # an address moves to the next gateway, on Linux
python3 comparison/compare.py  # the same answers as NGINX for the same requests
python3 comparison/php/run.py  # the same for two sites with PHP, with nginx and php-fpm
comparison/cache-tests/run.sh <folder>  # the public tests for HTTP caches
python3 comparison/attack-filter/run.py <folder>  # the tests of the OWASP rules
python3 demos/step_3b.py      # certificates that a quantum computer can't fake
python3 demos/step_3.py       # chats and gRPC calls go on while the certificate is replaced
```

`CLAUDE.md` explains the crates and the code rules.
