# HTTP/3, WebSocket and calls

## HTTP/3

There is nothing to turn on: an address with [TLS](https.md) has HTTP/3 on the same port number with UDP, and browsers move over by themselves. **Open that port in the firewall for UDP too.** `limentin status` counts who uses it.

```toml
[[listeners]]
address = "0.0.0.0:443"
http3_port = 443   # only needed when something in between changes the port
tls = { certificates = ["site"] }
```

A download goes on when a laptop leaves its Wi-Fi. To the servers, `http3 = true` in a pool with `tls` does the same, with TCP as the way out when UDP doesn't get through.

## WebSocket

Goes through without anything in the config. A connection that is silent for longer than the gateway's `limits.idle_seconds` ends, so give chats more time:

<!-- in: virtual_servers -->

```toml
routes = [
  { path = "/", pool = "app" },
  { path = "/chat", pool = "app", idle_seconds = 3600 },
]
```

A reload doesn't end open connections. When the gateway stops, clients get a goodbye between two messages.

## gRPC

Needs HTTP/2 to the servers. That is on with TLS, and otherwise you turn it on:

```toml
[[pools]]
name = "orders"
servers = ["10.0.0.1:9000"]
http2 = true
health = { grpc = "shop.Orders" }

[[virtual_servers]]
name = "api"
listen = "0.0.0.0:443"
routes = [{ path = "/shop.Orders", pool = "orders" }]

[[listeners]]
address = "0.0.0.0:443"
tls = { certificates = ["site"] }
```

## WebTransport

For games and live data: many streams and quick, unreliable messages in one connection.

```toml
[[pools]]
name = "live"
servers = ["10.0.0.3:443"]
http3 = "only"
tls = { name = "live.internal" }

[[virtual_servers]]
name = "shop"
listen = "0.0.0.0:443"
rules = [{ when = "path starts_with '/live' && header.origin != 'https://shop.example'", refuse = true }]
routes = [{ path = "/live", pool = "live", webtransport = true }]

[[listeners]]
address = "0.0.0.0:443"
tls = { certificates = ["site"] }
```

## Calls with WebRTC

A media server that several people talk through usually needs thousands of open ports. Behind the gateway it needs none:

```toml
[[webrtc]]
name = "calls"
listen = "0.0.0.0:443"        # UDP. HTTP/3 can use the same address
public = "203.0.113.7"        # where clients find it

[[pools]]
name = "media"
servers = ["10.0.0.3:8080", "10.0.0.4:8080"]

[[virtual_servers]]
name = "calls"
listen = "0.0.0.0:443"
routes = [{ path = "/live", pool = "media", webrtc = "calls" }]

[[listeners]]
address = "0.0.0.0:443"
tls = { certificates = ["site"] }
```

The gateway reads the answers of the media servers on that route. Only the calls that they announce get in, everything else on that port is dropped. It never decrypts what people say or show, but it knows how well it arrives: lost packets, delays and why a call ended are in the log, as `call.lost`, `call.client_ms` and `call.end`.
