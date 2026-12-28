# Files, PHP and the cache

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

The gateway remembers a file for one second, so a change is seen after a second at the latest.

To put a new version in place at once, let `/srv/site` be a link and rename a new one over it.

## PHP

For WordPress, Laravel, Symfony and the like, there is a template. Files go out as they are, and scripts to `php-fpm`:

<!-- do: a shop in PHP
sudo apt-get install -y --no-install-recommends --no-download php-fpm > /dev/null 2>&1 &&
sudo mkdir -p /var/www/shop && echo '<?php echo "Hello from PHP at ", $_SERVER["REQUEST_URI"];' | sudo tee /var/www/shop/index.php > /dev/null &&
echo "<svg/>" | sudo tee /var/www/shop/logo.svg > /dev/null && sudo systemctl start php8.3-fpm
-->

```console
$ sudo limentin new php /etc/limentin/limentin.toml host=shop.example.com folder=/var/www/shop contact=you@example.com
the config is good
/etc/limentin/limentin.toml is written. Have a look at it, and then: limentin reload
$ sudo usermod --append --groups www-data limentin
$ sudo systemctl restart limentin
```

Only paths that lead to a script reach PHP. `/photo.jpg/a.php` is a 404, because PHP could run the photo, which a visitor may have uploaded. If your site needs such paths, write `any_path = true` next to `folder` in `fastcgi`.

On Debian and Ubuntu, only the group `www-data` may talk to `php-fpm`, so the user of the gateway joins it. Otherwise visitors get a 502, and `limentin status` says `Permission denied`. On Fedora and RHEL, add `limentin` to `listen.acl_users` in `/etc/php-fpm.d/www.conf` instead.

<!-- do: a page, an address that index.php takes care of, and a file
get() { curl --insecure --resolve shop.example.com:443:127.0.0.1 "https://shop.example.com$1"; }; get / | grep "Hello from PHP at /" && get /product/7?size=2 | grep "Hello from PHP at /product/7?size=2" && get /logo.svg | grep svg
-->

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
- **The disk has two limits:** `mb` for the room, and `answers` for how many there are, 500,000 without it. When one is reached, the answer goes that nobody has asked for the longest. The gateway holds a list of them in memory, so raise `answers` for a cache of many small files, and lower it on a computer with little memory.
- **Is it from the cache?** `limentin explain`, the header `Cache-Status` with `tell_clients = true`, or `${cache}` in the log: `hit`, `miss` and so on.

After a change that can't wait:

```bash
sudo limentin purge pages https://example.com/news/1
sudo limentin purge pages 'https://example.com/news/*'
sudo limentin purge pages --tag product-17      # what the server named in Cache-Tag
```

## Smaller answers

`compression = {}` packs texts with zstd, Brotli or gzip, whatever the client knows.

How hard it tries is a level for each of the three. These are the ones without the option:

<!-- in: virtual_servers -->
```toml
compression = { levels = { zstd = 3, br = 5, gzip = 5 } }
routes = [{ path = "/", pool = "app" }]
```

- **A higher level makes answers a little shorter and costs much more computing time.** From zstd 3 to 6, a page gets about 6 % shorter and takes three times as long. Go higher when your line is slow and your processor has nothing to do, and lower when it is the other way round.
- **Files from a folder are packed once** and stay in memory, up to 4 MB each. So a high level, such as `br = 9`, costs little for a site of files. Answers of your own servers are packed anew for each client.
