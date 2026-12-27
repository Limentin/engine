# Share the work between servers

```toml
[[pools]]
name = "app"
balance = "least-connections"
servers = [
  "10.0.0.1:8080",
  { address = "10.0.0.2:8080", weight = 2 },
  # Only helps while fewer than `min_available` of the others are there.
  { address = "10.0.0.9:8080", group = 1 },
]
min_available = 1
health = { path = "/health", interval_seconds = 2 }
```

| `balance` | Who gets the next request |
|---|---|
| `round-robin` | One after the other. This is what happens without the line |
| `least-connections` | The one with the least to do |
| `least-time` | The one that answers fastest |
| `random` | The better of two that were picked at random |
| `hash` | Always the same one for the same `hash`, such as `"client"` |

An address can also be a name, which is looked up again now and then, or a socket such as `"unix:/run/app.sock"`.

## Which servers work

Without `health`, the gateway learns it from requests: after three failures in a row, a server gets a break of ten seconds. `passive = { failures = 5, pause_seconds = 30 }` changes that.

With `health`, it asks by itself. `{ path = "/health" }` wants an answer below 400. `{}` only connects. `{ grpc = "shop.Orders" }`, `{ dns = "example.com" }` and `{ command = "/usr/local/bin/check" }` are for other services.

**Let the health page only be good when the server can really work**, for example when its database answers. But don't let it depend on something that all servers share, or all of them are gone at the same moment.

## When a server fails

A request that nobody has worked on yet goes to one more server, or to several with `attempts`. One that may have changed something, such as an order, is never sent twice.

```toml
[[pools]]
name = "app"
servers = ["10.0.0.1:8080", "10.0.0.2:8080"]
retry = { attempts = 3, within_seconds = 5, statuses = [503] }
```

## Take a server out

```bash
sudo limentin server app 10.0.0.2:8080 drain     # finishes what it has, gets nothing new
sudo limentin status                             # until ACTIVE is 0
sudo limentin server app 10.0.0.2:8080 enabled
```

## Clients that have to stay with their server

```toml
[[pools]]
name = "app"
servers = ["10.0.0.1:8080", "10.0.0.2:8080"]
sticky = { by = "own-cookie" }
```

`by` can also be `client`, `path`, or a cookie or header that the application sets, such as `cookie:session`.

## When there is too much to do

Servers that get more than they can do answer everybody slowly. It is better to answer some of them at once with a no:

```toml
[[pools]]
name = "app"
servers = [{ address = "10.0.0.1:8080", connections = 100 }]
queue = { length = 200, timeout_seconds = 2 }
failing = { percent = 50, seconds = 10, requests = 20 }
```

`connections` is the most that a server gets at the same time. Others wait in the `queue`. With `adaptive = { min = 2, max = 500 }` instead, the gateway finds out by itself how much is good. `failing` stops asking a pool that only gives errors, and lets a few requests through to see when it is over.

## TLS to the servers

```toml
[[pools]]
name = "app"
servers = ["10.0.0.1:8443"]
tls = { name = "app.internal", authorities = "/etc/limentin/authority/authority.pem" }
```

`name` is what the certificate of the servers has to say. Without `authorities`, it has to come from one that everybody knows.
