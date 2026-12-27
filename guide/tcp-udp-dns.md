# TCP, UDP and DNS

## Anything that isn't HTTP

A `stream` is a virtual server for a database, a mail server or a game. It uses the same pools, limits, logs and conditions.

```toml
[[streams]]
name = "database"
listen = "0.0.0.0:5432"
pool = "database"
idle_seconds = 3600
rules = [
  { when = "client not in ['10.0.0.0/8']", refuse = true },
  { limit = "each-client" },
]

[[pools]]
name = "database"
servers = ["10.0.1.1:5432", { address = "10.0.1.2:5432", group = 1 }]
health = {}
```

The bytes go through as they are. When a server dies, its connections are gone, and new ones go to another one.

- **TLS** for clients comes with a `listeners` entry, as for [HTTPS](https.md). For PostgreSQL, add `start_tls = "postgres"` to the stream.
- **TLS that the servers do themselves:** with `pass_tls = true`, the gateway only reads which name the client wants. So several streams with `hosts` can share an address.
- **Who is the client?** The servers see the gateway. With `send_proxy_protocol = "v2"` in the pool it tells them, if they understand that.

For UDP, say how many datagrams answer one question, so that the gateway knows when it is over:

```toml
[[streams]]
name = "time"
protocol = "udp"
listen = "0.0.0.0:123"
answers = 1
pool = "time"

[[pools]]
name = "time"
servers = ["10.0.1.5:123", "10.0.1.6:123"]
```

## Answer questions of DNS

The gateway can ask your resolvers, remember what they say, and answer some questions itself:

```toml
[[dns]]
name = "office"
listen = "0.0.0.0:53"
pool = "resolvers"
clients = ["10.0.0.0/8"]
rules = [
  { when = "dns.name == 'printer.office.example'", answer = { text = "10.0.0.77" } },
  { when = "dns.name ends_with '.ads.example'", answer = { text = "NXDOMAIN" } },
]

[[pools]]
name = "resolvers"
servers = ["9.9.9.9:853", "149.112.112.112:853"]
tls = { name = "dns.quad9.net" }
```

`clients` is there because somebody else would use an open resolver to attack others.

## Several places for one name

It can also answer for a zone of its own, with the address of a place that works:

```toml
[[sites]]
name = "paris"
addresses = ["192.0.2.1"]
pools = ["app"]

[[sites]]
name = "montreal"
addresses = ["198.51.100.1"]
pools = ["montreal"]

# From here, one can only see whether Montreal answers at all.
[[pools]]
name = "montreal"
servers = ["198.51.100.1:443"]
health = {}

[[dns_zones]]
name = "shop.example"
name_servers = ["ns1.shop.example", "ns2.shop.example"]
contact = "hostmaster@shop.example"
records = '''
ns1 A 192.0.2.1
ns2 A 198.51.100.1
'''
names = [{ name = "@", seconds = 30, sites = ["paris", "montreal"] }]

[[dns]]
name = "public"
listen = "0.0.0.0:53"
zones = ["shop.example"]
```

When Paris doesn't work any more, new visitors get the address of Montreal after at most 30 seconds. With several gateways, each place says for itself whether it works. The [options of `sites`](options/sites.md) and [`dns_zones`](options/dns_zones.md) also know shares, countries and spare places.
