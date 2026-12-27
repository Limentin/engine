# Run it safely

## What is already so

- The gateway runs as a user without rights, and the service lets it write only into its own folders. `systemd-analyze security limentin` shows all of it.
- Requests that two programs could read in different ways are refused, before any rule looks at them.
- Everything has a limit: connections, headers, waiting requests, memory for tables.
- What the gateway says to clients never names a server, a version or a path of yours.

## What is up to you

| | |
|---|---|
| **Close the other way in** | Servers behind the gateway must not be reachable without it. Otherwise nobody needs its rules |
| **Keep the numbers inside** | `metrics` and the [API](console-and-api.md) are for you. The API is only on a socket unless you make a route for it |
| **Secrets in files** | The config is seen by everybody who may look at the gateway. Files belong to `limentin`, with the mode 600 |
| **Trust few proxies** | Whoever is in `trusted_proxies` can say who the client is |
| **Set the headers your servers believe** | If a server trusts `X-User`, a rule has to set or remove it in every request: `headers = { set = { X-User = "${user}" } }`. That also takes out what a client sends as `X_User`. Some programs read the path from `X-Original-URL` or `X-Rewrite-URL`, past your rules: remove both if yours does |
| **Close ports** | Only those in `listen` have to be open. Remember UDP for HTTP/3 |

## Copies

The config, `/etc/limentin`, and what the gateway got by itself, `/var/lib/limentin`, are all there is. A copy of both and the package make the same gateway somewhere else.

```bash
sudo tar -czf limentin-copy.tar.gz /etc/limentin /var/lib/limentin
```

The copy has the keys of your certificates in it, so keep it like a password.

## How big?

Memory is mostly open connections, and caches, as large as you allow. A client that has asked and now waits takes about 32 KB, or 48 KB with TLS, so 10,000 of them need half a gigabyte. For the rest, try it with your own requests. `limentin status` and the numbers show what happens, and `limits.connections` keeps it from taking more than there is.

The gateway has one thread for each processor, or as many as a container may use. When other programs on the same computer need processors too, `limits.threads` makes them fewer. It counts from the next start on.

Each connection needs open files. The service allows a million of them. Without the service, look at `ulimit -n`.

## When you find a hole

Please don't write about it in public first. [SECURITY.md](../SECURITY.md) says how to report it.
