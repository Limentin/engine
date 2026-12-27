# Limits and attacks

## How much a client may ask for

```toml
[[limiters]]
name = "each-client"
by = "${client}"
requests = 20
burst = 40

[[limiters]]
name = "sign-ins"
by = "${client}"
requests = 5
seconds = 60

[[virtual_servers]]
name = "shop"
listen = "0.0.0.0:80"
rules = [{ limit = "each-client" }]
routes = [
  { path = "/login", pool = "app", rules = [{ limit = "sign-ins" }] },
  { path = "/", pool = "app" },
]
```

A client gets 20 requests a second, and 40 more at once after a break. Everything above that is a 429 with `Retry-After`. `by` can be anything that tells clients apart: `${user}`, `${header.x-api-key}`, `${tls.client_name}`. `concurrent` limits requests at the same time, and `bytes_per_second` how fast answers go out.

With IPv6, a client usually has a whole block of addresses (`/64`) and could take a new one for each request. So limiters, counters and budgets count the block as one client. People who share a block share its limit, such as those in one office.

**Not sure about the numbers?** With `dry_run = true` everybody gets through, and the log says who wouldn't have.

If a proxy or a load balancer stands in front of the gateway, all clients seem to have its address. Name it in `trusted_proxies`, and the gateway believes what it says about them:

```toml
trusted_proxies = ["10.0.0.0/24"]
```

## After too many mistakes

```toml
[[counters]]
name = "wrong-passwords"
by = "${client}"
seconds = 300

[[virtual_servers]]
name = "shop"
listen = "0.0.0.0:80"
rules = [{ when = "counter.wrong-passwords > 20", answer = { status = 403, text = "Try again later." } }]
routes = [
  { path = "/login", pool = "app", rules = [{ when = "status == 401", count = "wrong-passwords" }] },
  { path = "/", pool = "app" },
]
```

## Attacks in requests

A filter looks for attacks in addresses, headers, forms and JSON, with the rules of the [OWASP Core Rule Set](https://coreruleset.org), which come with the gateway.

```toml
[[filters]]
name = "web"

[[virtual_servers]]
name = "shop"
listen = "0.0.0.0:80"
rules = [{ filter = "web" }]
routes = [{ path = "/", pool = "app" }]
```

1. **Watch first.** Like this, a filter refuses nothing. It writes down what it would have refused.
2. **Look after a few days** of normal use: `sudo limentin found web`. If something is no attack, copy the line it gives you into `except`.
3. **Then refuse:** `mode = "block"`.

A filter makes attacks harder, but it doesn't repair an application. And it costs work, about six times that of a request without one, so turn it on where strangers can send something, not for pictures.

## Programs that nobody invited

```toml
[[bots]]
name = "programs"
challenge = true

[[virtual_servers]]
name = "shop"
listen = "0.0.0.0:80"
rules = [{ when = "path starts_with '/prices'", bots = "programs" }]
routes = [{ path = "/", pool = "app" }]
```

A browser gets a page once that does a short calculation, and then it is let in for a day. That makes it expensive to copy a site, but a program that controls a real browser still gets through. It isn't for an API, because there all clients are programs.

## Limits that are always there

Long headers, connections that never finish asking, too many connections: the gateway has a limit for each, in [`limits`](options/limits.md). A body can be as long as it wants, unless you say something else:

```toml
limits = { max_request_bytes = 10_000_000 }
```
