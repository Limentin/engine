# Engine

Limentin, a gateway in Rust: one program that stands in front of your servers, for HTTP/1 to HTTP/3, TCP, UDP and DNS.

**Want to use it?** The [guide](guide/README.md) starts with [installing it](guide/install.md) and [a first site](guide/first-site.md), and has a page for each topic, every [command](guide/commands.md) and every [option](guide/options/README.md). [SECURITY.md](SECURITY.md) says how to report a flaw.

What it does: virtual servers, pools, health checks, retries, sticky clients, reload, a config API, TLS with automatic certificates and post-quantum keys, HTTP/2, HTTP/3 to clients and servers, WebTransport, WebRTC, WebSocket and gRPC, rules, limits, compression, logs, metrics and traces, plugins in a sandbox, a cache, files from disk, sign-in with an identity provider, tokens, keys and signed links, a filter for attacks and bots, a forward proxy for the way out, connected devices with MQTT, routing to AI models with budgets, several gateways that work as one, with program upgrades that lose no request, and DNS that sends clients to a site that works.

Other repositories: `kubernetes` runs it in a cluster, `plugins` has the kit to write plugins and the first ones, `ui` is the web console, and `iac` the provider for Terraform.

## Working on it

`CLAUDE.md` explains the crates and the code rules.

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
guide/test/walk.sh             # a newcomer installs it, puts a site behind it and finds a fault, in Docker
packaging/try.sh               # the packages on clean systems, in Docker
fuzz/run.sh all                # made-up bytes for everything that reads what strangers send
sudo demos/moving_address.py  # an address moves to the next gateway, on Linux
python3 comparison/compare.py  # the same answers as NGINX for the same requests
python3 comparison/php/run.py  # the same for two sites with PHP, with nginx and php-fpm
comparison/cache-tests/run.sh <folder>  # the public tests for HTTP caches
python3 comparison/attack-filter/run.py <folder>  # the tests of the OWASP rules
python3 demos/step_3b.py      # certificates that a quantum computer can't fake
python3 demos/step_3.py       # chats and gRPC calls go on while the certificate is replaced
```

## In a container

One `Dockerfile` builds the code of this folder into two images. They share the build, so the second one takes seconds. The first one takes long, 23 minutes with four cores: the program is optimised as a whole, as for a release.

| Image | Command | What is in it |
|---|---|---|
| Alpine | `docker build --tag limentin:alpine .` | The program, a shell, the usual authorities, the folders of the gateway and a health check |
| Static | `docker build --tag limentin:static --target static .` | The program and not one other file |

```bash
docker run --publish 80:80 --publish 443:443 --publish 443:443/udp \
  --volume "$PWD/limentin.toml:/etc/limentin/limentin.toml:ro" limentin:alpine
```

The static image runs the same way, but what a config needs has to be mounted:

- A pool with TLS needs `authorities`, or the file of this computer: `--volume /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro`.
- Long answers for slow clients wait in `/tmp`: `--tmpfs /tmp`.
- A socket for `limentin status` needs its folder: `--tmpfs /run/limentin:uid=65532`. Then `docker exec <container> /limentin status` works.

The image of a release is a third one. `packaging/image.sh` makes it out of the finished archives, with the console in it.

## Licence

[Apache 2.0](LICENSE). The code in `vendor/` and the OWASP rules in `crates/waf/crs` have their own licence files.
