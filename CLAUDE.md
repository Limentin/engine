# Engine: Claude instructions

Limentin, the gateway: one Rust workspace, one program.

## Commands

```bash
cargo test -p limentin-base name          # while you work: the narrowest test
python3 scripts/check_crates.py          # after a change to a Cargo.toml or the manifest
guide/options.py                         # after a change to an option or its description
LIMENTIN=target/debug/limentin guide/test/pages.py   # after a change to the guide
./check.sh                               # once, before you push: CI runs the same
```

## Crates

`ci/crate-architecture.toml` says which crates exist, their layer and what each may use. `scripts/check_crates.py` enforces it. The strategy is MarketBeast's.

| Layer | Crates, once their code exists | Holds |
|---|---|---|
| Foundation | `base`, `request`, `expression`, `config-file`, `config-rules`, `config`, `tls`, `workers`, `message` | Names and errors, the request model, the language of the rules, the config as it is written, the rules with what they use, the config model, certificates, the threads that serve connections with their memory, what requests and answers of HTTP/2 and HTTP/3 have in common |
| Part | `http`, `http2`, `client`, `upstream`, `rules`, `limits`, `access`, `observe`, `acme`, `authority`, `stream`, `quic`, `webrtc`, `plugin-host`, `cache`, `files`, `waf`, `forward`, `mqtt`, `ai`, `cluster`, `address`, `dns`, `fastcgi`, `nginx-import`, `compare`, `templates` | Protocols, HTTP/2 for clients, the real address of a client, pools and health checks, matching and tables, limits and counters, who may come in (passwords, sign-in, tokens, keys, links) and credentials for backends, logs with metrics and traces, certificates that the gateway gets by itself, a private authority for the command line, TCP and UDP that isn't HTTP, QUIC with HTTP/3, WebRTC packets and sessions, the sandbox for plugins, answers that are kept, files from disk, attacks and bots, who may go out where, the packets of MQTT, what is said to AI models and their tools, the talk between gateways, addresses of this computer that come and go, DNS questions with zones, answers and sites, servers for scripts, the config of NGINX as one of ours, the answers of two gateways side by side, configs to begin with |
| Assembly | `lane`, `calls`, `tunnels`, `devices`, `streams`, `models`, `share`, `status`, `proxy`, `admin` | The fast way for ordinary requests, the packets of WebRTC calls, the connections of forward proxies, connected devices with their brokers, connections and sessions that aren't HTTP, who answers for a model, what gateways tell each other and hand over, the status and the metrics, the request path and the listeners, the config API |
| Composition | `limentin` | The command line. Wiring only |

**Create a crate when its first code lands, not before, and change the manifest in the same change.** Packages are named `limentin-<crate>`.

Before adding code, pick its owner:

1. One part owns the behaviour: that part.
2. Several parts need the same type: a foundation crate.
3. Something has to call several parts: `proxy` or `admin`.
4. Nothing fits: change the design and the manifest first.

A part never uses another part. An outside library is listed in the manifest for each crate that uses it.

## How a request goes through

`proxy::listen` accepts, `tls` has the certificates, and `client` finds out who the client is, `request::read` refuses what can be read in two ways, `rules` picks the virtual server and the route, `proxy::visit` runs the rules of the config, `http` cleans the headers, `upstream` picks a server and sends over connections that it keeps open. `acme` only writes files, which are noticed like any others. One `Snapshot` holds a checked config and all that is made from it: a request keeps the one it started with, and `Gateway::apply` swaps it as a whole.

**Most requests take the lane.** `workers` has one thread for each core, and a connection stays on one of them. `proxy::lane` first offers every request to the crate `lane`, which answers the ordinary ones by itself: a short body, a pool that speaks HTTP/1, and rules that `lane::plan` knows. It is for HTTP/1 (`lane::serve`), HTTP/2 (`http2::serve`) and HTTP/3 (`quic::requests`), where `message::ToClient` is the way back to the client. Whatever isn't ordinary leaves the lane before anything has happened to it and goes the long way below. **So a rule, a log field or a header exists twice: change both, or make `lane::plan` leave it to the long way.** `crates/proxy/tests/lane.rs` compares the two. What gets packed is decided for both in `http::fitting`, and `http::packer` packs. A file is packed once, and `files::made` keeps the copy. What each request changes, such as a counter, is there once for each thread (`workers::Each`): two processors that write to the same memory in turns wait for each other. For HTTP/3 each thread has its own socket, and the id of a connection says which one it belongs to. Measure before and after a change to the lane, with one core and with two (`bench/gateways.py` in the workspace).

The long way: `proxy::facts::Known` is all that rules and logs know about one request. When it is dropped, the request is over, and `record` writes its log line, numbers and trace. HTTP/3 comes in through `proxy::quic` instead of `listen`: `quic` turns a connection into the same requests, with its own code (`quic::requests`) or, for WebTransport, tunnels for UDP and early data, with the library h3 (`quic::serve`), and from `listen::respond` on everything is the same. `proxy::backend` says whether a pool is asked over TCP (`upstream`) or QUIC (`quic::Peers`). A WebTransport session starts as a request, and then `quic::carry` joins its two ends, while `proxy::session` keeps what it needs. For a route with `webrtc`, `proxy::calls` reads the answers of the server and announces its calls, `webrtc::Calls` decides which packets get in, and the crate `calls` carries them, also for clients without UDP. When a call is over, `proxy::over` tells the logs. A TCP connection or UDP session of a stream goes through the crate `streams` instead, `stream` carries its bytes, and `streams::Talk` is what `Known` is for a request. For a rule with `plugin`, `proxy::plugins` hands the request, the answer or a piece to `plugin_host`, which runs the WebAssembly file or asks the service. For a rule with `cache`, `proxy::cached` works out the key and gives `cache` a way to ask the pool, so `cache` decides alone when it asks. A route with `files` asks `files` first and goes on to its pool or to another route when nothing is there. `files::Folder` remembers for a second what is at a path, for both ways: `lane::disk` sends a file, by `sendfile` if there is no TLS, and what isn't a plain file goes the long way. `proxy::jump` leads requests from route to route, also because of an answer. For a pool with `fastcgi`, `proxy::scripts` prepares the request and `fastcgi` asks the server. A rule with `filter` is only remembered. After the rules, `proxy::filter` asks `waf` once, before the files, the cache and the pool, about what the client sent, and later about the answer. Only `waf::engine` knows the library that reads the OWASP rules in `crates/waf/crs`. `proxy::entry` has the rules about who may come in: `access::Access` holds what they need from the config, and `proxy::web` asks identity providers for it. Credentials for a backend are added in `Trip::send`, after captures and the key of the cache. On an address of a forward proxy, `listen::respond` hands each request to `tunnels::answer`, and `listen::serve` hands SOCKS5 and transparent connections to `tunnels::let_in`. `forward` says whether a client may go there, `tunnels::way` checks the addresses after the DNS answer, and `proxy::tunnels` gives both what they need from the gateway. Devices with MQTT go from `listen::serve`, or from `proxy::forward` for a WebSocket, to `devices::serve`: it signs them in, finds their group, their rights and their broker, and then `mqtt::carry` looks at each packet. `proxy::devices` gives it what it needs from the gateway. A route with `ai` or `mcp` ends in `proxy::models`, which gives `models::Service` a way to ask a pool: `ai` reads and translates, `models` finds the providers, asks them one after the other and settles the budgets. A pool with a `picker` asks `models::pick` which server it is. With `[cluster]`, `share` tells the other gateways what `proxy::together` finds new, and uses what they tell; `cluster` only carries it. All changes of the config go through `admin::versions`, which asks the others first. DNS questions come in through the crate `streams` too, or through `proxy::dns` for a route with `dns`. Each one is a `Talk` of its own. `streams::dns` runs its rules and asks the servers of a pool, and `dns` reads it, answers from the zones and the cache, and chooses the site. `share` tells the others which sites work. `share::handover` and `admin::handover` give everything to a new process. A route with `admin` ends in `proxy::api`, which finds the role and hands the request to `admin`. What has to survive that (health, counters, sticky clients, calls, caches, sessions, quotas, budgets) lives outside of it. A `Config` that exists is valid: put checks in `config::check`, not in the code that uses it.

## Code rules

- **No `unwrap`, `expect`, `panic!`, `todo!` or `unreachable!`**, and no direct indexing such as `bytes[4]`. A gateway reads bytes sent by strangers. Return an error, or use `.get()`. The lints in `Cargo.toml` refuse the rest.
- **The only exception** is a line that provably can't fail, marked on the spot with `#[expect(clippy::expect_used, reason = "why it can't fail")]`. `#[allow]` is refused.
- **In tests**, `expect("why")` is fine and `unwrap()` still isn't.
- **No `unsafe`.** An exception is a decision for the workspace's `docs/decision-log.md`.
- **Messages:** `Level::Error.log(…)` for what failed, `Warning` for what may become a problem, `log(…)` for the rest. What strangers can cause goes through a `QuietLog`. Where they end up is up to `[[error_logs]]`.
- **Printing:** `writeln!` on a handle and look at the result. `println!` panics when nobody reads it.
- **Format:** `cargo fmt`, 100 columns, 2 spaces.
- **Never block the runtime**, and never hold a lock across an `.await`.
- **Every queue, buffer, table and timeout has a limit.** Anyone can open connections.
- **Futures of a request stay small.** hyper moves them, so a rare path with an `.await` goes in `Box::pin`.
- **Decisions apart from I/O:** when a function mixes a decision and network access, move the decision into a pure function and test that.

## Tests

- `comparison/` holds a typical `nginx.conf`, its translation and the answers of NGINX. A difference is a mistake unless it is in `WANTED` with its reason.
- After a change to `nginx-import`, `compare`, `fastcgi` or to how a route is chosen, run `python3 comparison/php/run.py` where there is NGINX and php-fpm. Each difference needs its reason in `known.toml`.
- After a change to `cache`, run `comparison/cache-tests/run.sh` (it says where the tests come from). No line may say `fail`.
- After a change to `waf` or its rules, run `python3 comparison/attack-filter/run.py <folder>` (it says where the rules come from). Each difference needs its reason in `known.toml`.
- Unit tests are in one `mod tests` at the end of each source file. Each test checks one rule and its name says which.
- Everything that reads bytes from the network also gets tests with cut, oversized and malformed input.
- A test of something that must be refused also shows that the same input gets through without the check.

- After a change to `http2`, run [h2spec](https://github.com/summerwind/h2spec) against an address with TLS. All its tests pass.
- After a change to what reads bytes of strangers, run `fuzz/run.sh <target>`. What it finds becomes a unit test.
- After a change to the guide's first three chapters or to `packaging/`, run `guide/test/walk.sh` or `packaging/try.sh`. Both need Docker and a package (`packaging/program.sh`, then `packaging/package.sh`).

## Guide

`guide/` is for people who use Limentin and don't know its code. Every config in it is checked, so it is a whole file or a part that `guide/test/pages.py` can fit into one. The pages in `guide/options` are made from the descriptions in `config-file`: write those for the same people.

## Commits

Conventional commits. Commit and push here first, then the workspace bumps its submodule.
