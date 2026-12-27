# Send requests somewhere

A **virtual server** listens and answers for names. Its **routes** say which path goes to which pool. **Rules** change, answer or refuse.

```toml
[[virtual_servers]]
name = "shop"
listen = ["0.0.0.0:80", "[::]:80"]
hosts = ["shop.example.com", "*.shop.example.com"]
routes = [
  { path = "/", pool = "app" },
  { path = "/api", pool = "api", strip_prefix = true },
  { path = "/status", exact = true, pool = "api" },
  { matches = '\.(png|jpg)$', pool = "app", idle_seconds = 5 },
]
```

- Several virtual servers can share an address. The name in the request decides, and one without `hosts` takes the names that no other one has.
- `path = "/api"` means `/api` and everything below it, not `/apitest`. The longest path wins, wherever it stands in the list. A path with `exact` goes before all others, and patterns (`matches`) before those without it.
- With `strip_prefix`, the server gets `/orders` instead of `/api/orders`.

## Rules

A rule has a condition, `when`, and says what happens. Without a condition, it always does. Rules run in their order, first those of the virtual server, then those of the route.

```toml
[[virtual_servers]]
name = "shop"
listen = "0.0.0.0:80"
routes = [{ path = "/", pool = "app" }]
rules = [
  # An address that moved. ${1} is what the first brackets caught.
  { when = "path ~ '^/old/(.*)'", redirect = { to = "/new/${1}", status = 301 } },
  # The server gets another path than the client asked for.
  { when = "path ~ '^/item/([0-9]+)$'", rewrite = "/product?id=${1}" },
  # Another pool for some.
  { when = "header.x-preview == 'yes'", pool = "next" },
  # Headers for the server, and for the client.
  { headers = { set = { X-Country = "${header.cf-ipcountry}" }, remove = ["X-Debug"] } },
  { answer_headers = { set = { X-Frame-Options = "DENY" }, remove = ["X-Powered-By"] } },
  # An answer of the gateway itself.
  { when = "path == '/robots.txt'", answer = { text = "User-agent: *\nDisallow: /\n" } },
  # Instead of an answer that nobody should see.
  { when = "status in [502, 503, 504]", answer = { status = 503, text = "Back in a minute.\n" } },
]
```

`redirect`, `answer` and `refuse` end the request, and `last = true` skips the rules after it. Rules about the answer, such as the last two, run when the server has answered.

[Values and conditions](values.md) lists all that rules can ask about. Nothing in them can be slow or go on for ever: there are no loops, and a pattern takes time that only grows with the length of the text.

What is in a request is never trusted by itself: headers that say who the client is, such as `X-Forwarded-For`, are replaced, unless the request comes from one of your `trusted_proxies`.

## The same rules in several places

```toml
[[policies]]
name = "careful"
rules = [
  { security_headers = {} },
  { limit = "each-client" },
]

[[virtual_servers]]
name = "shop"
listen = "0.0.0.0:80"
policies = ["careful"]
routes = [{ path = "/", pool = "app" }]
```

## Many addresses that moved

A table is quicker to read than a hundred rules, and quicker to run:

```toml
[[tables]]
name = "moved"
by = "${path}"
entries = { "/team" = "/about/people", "/jobs" = "/careers" }

[[virtual_servers]]
name = "shop"
listen = "0.0.0.0:80"
routes = [{ path = "/", pool = "app" }]
rules = [{ when = "table.moved", redirect = { to = "${table.moved}", status = 301 } }]
```

Tables also compare networks (`kind = "network"`), ranges of numbers (`"range"`) and places in the world (`"place"`, with a file of MaxMind).

## A new version for some visitors

```toml
[[splits]]
name = "design"
by = "${visitor}"
parts = [{ value = "new", percent = 10 }, { value = "old", percent = 90 }]

[[virtual_servers]]
name = "shop"
listen = "0.0.0.0:80"
visitor_cookie = "visitor"
routes = [{ path = "/", pool = "app" }]
rules = [{ when = "split.design == 'new'", pool = "next" }]
```

Because the split goes by visitor, everybody keeps the version they got. With `{ copy_to = { pool = "next", percent = 1 } }`, the new version gets copies of real requests, and nobody waits for its answers.
