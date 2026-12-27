# Files and the cache

## A site from a folder

```toml
[[virtual_servers]]
name = "site"
listen = "0.0.0.0:80"
compression = {}
routes = [
  { path = "/", files = "/srv/site" },
  { path = "/app", strip_prefix = true, files = { folder = "/srv/app", fallback = "/index.html" } },
  { path = "/downloads", strip_prefix = true, files = { folder = "/srv/downloads", listing = true } },
]
```

- `fallback` is for applications in the browser that have addresses of their own.
- With `pool` next to `files`, what isn't in the folder comes from the servers.
- Files that begin with a dot are never sent, scripts neither, and no path or link leads out of the folder.
- The user `limentin` has to be able to read the folder: `sudo -u limentin ls /srv/site`.

To put a new version in place at once, let `/srv/site` be a link and rename a new one over it.

## Keep answers

```toml
[[caches]]
name = "pages"
memory_mb = 512
disk = { folder = "/var/cache/limentin/pages", mb = 10_000 }

[[virtual_servers]]
name = "site"
listen = "0.0.0.0:80"
routes = [{ path = "/", pool = "app" }]
rules = [
  { when = "path starts_with '/static/'", cache = "pages" },
  { when = "path starts_with '/news'", cache = { in = "pages", seconds = 60, stale_on_error_seconds = 3600 } },
]
```

The first rule keeps what the server allows with `Cache-Control`. The second one also keeps pages about which the server says nothing, for a minute. When the server fails, visitors get the old page for up to an hour instead of an error.

- **A thousand visitors for one page are one request** for your server.
- **Nobody gets the page of somebody else:** answers for clients with cookies or passwords are only kept when the server allows it itself, and an answer that sets a cookie never.
- **Is it from the cache?** `limentin explain`, the header `Cache-Status` with `tell_clients = true`, or `${cache}` in the log: `hit`, `miss` and so on.

After a change that can't wait:

```bash
sudo limentin purge pages https://example.com/news/1
sudo limentin purge pages 'https://example.com/news/*'
sudo limentin purge pages --tag product-17      # what the server named in Cache-Tag
```

## Smaller answers

`compression = {}` packs texts with zstd, Brotli or gzip, whatever the client knows.
