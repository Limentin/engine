# Coming from NGINX

The gateway can read your `nginx.conf`, say what became of each line, and run next to NGINX, so that you can compare both with real requests before you switch. [Install it](install.md) on the same computer. The package leaves NGINX alone, and doesn't listen anywhere yet.

<!-- do: a shop, as it may run today
sudo apt-get install -y --no-install-recommends --no-download nginx > /dev/null 2>&1 &&
sudo mkdir -p /srv/shop/static /srv/app/cart /etc/letsencrypt/{live,archive}/shop.example.com &&
echo "The shop" | sudo tee /srv/app/index.html > /dev/null &&
echo "Your cart" | sudo tee /srv/app/cart/index.html > /dev/null &&
echo "<svg/>" | sudo tee /srv/shop/static/logo.svg > /dev/null &&
limentin authority create ca --classic && limentin authority sign ca shop shop.example.com &&
sudo cp ca/authority.pem /usr/local/share/ca-certificates/ca.crt && sudo update-ca-certificates > /dev/null 2>&1 &&
sudo install -m 0644 ca/shop.pem /etc/letsencrypt/archive/shop.example.com/fullchain1.pem &&
sudo install -m 0600 ca/shop.key /etc/letsencrypt/archive/shop.example.com/privkey1.pem &&
sudo ln -s ../../archive/shop.example.com/privkey1.pem /etc/letsencrypt/live/shop.example.com/privkey.pem &&
sudo ln -s ../../archive/shop.example.com/fullchain1.pem /etc/letsencrypt/live/shop.example.com/fullchain.pem &&
sudo chmod 0700 /etc/letsencrypt/live /etc/letsencrypt/archive &&
sudo rm /etc/nginx/sites-enabled/default &&
sudo tee /etc/nginx/conf.d/shop.conf > /dev/null << 'END' &&
upstream app {
  server 127.0.0.1:3000;
}
limit_req_zone $binary_remote_addr zone=carts:10m rate=20r/s;
server {
  listen 80;
  server_name shop.example.com;
  return 301 https://$host$request_uri;
}
server {
  listen 443 ssl;
  server_name shop.example.com;
  ssl_certificate /etc/letsencrypt/live/shop.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/shop.example.com/privkey.pem;
  location / {
    proxy_pass http://app;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
  }
  location /cart/ {
    limit_req zone=carts burst=20 nodelay;
    proxy_pass http://app;
  }
  location /static/ {
    root /srv/shop;
    expires 1d;
  }
  location = /old {
    return 301 /cart/;
  }
}
END
sudo systemctl restart nginx
-->
<!-- do: its server, and some visitors
python3 -m http.server 3000 --directory /srv/app > /dev/null 2>&1 &
-->
<!-- do: visitors
for path in / /cart/ /static/logo.svg /old /nothing /?page=2; do curl --resolve shop.example.com:443:127.0.0.1 --output /dev/null "https://shop.example.com$path" || exit 1; done
-->

## 1. Translate it

```console
$ sudo limentin import /etc/nginx/nginx.conf /etc/limentin/limentin.toml --port 80=18080 --port 443=18443
/etc/limentin/limentin.toml: … lines, … translated, … not needed, 2 with a difference, 0 not translated
/etc/limentin/limentin.md: what became of them. Have a look at both, and then: limentin reload
the config is good
```

NGINX has the ports 80 and 443, so the gateway takes others for now. A config that you have changed already is never written over: move it away first, or import into another file.

The comments in `limentin.toml` say which line each part comes from. `limentin.md` is a report with every line in one of four groups. Read the last two:

| Group | Means |
|---|---|
| Translated | The gateway does the same |
| Not needed | It does that by itself |
| **Translated with a difference** | The report says what is different |
| **Not translated** | The report says why, and what to do instead |

Where a check of who may come in couldn't be translated, everybody gets a 501, so nothing is open by mistake.

Lua, `uwsgi_pass`, `sub_filter` and modules for images aren't translated. Most Lua is a [rule](routes-and-rules.md) or a [plugin](plugins.md) here.

## 2. Run it next to NGINX

```console
$ sudo limentin reload
/etc/letsencrypt/live/shop.example.com/fullchain.pem: Permission denied (os error 13)
```

That is common, and does no harm: the gateway goes on with the config that it had. NGINX starts as root and may read everything. The gateway never is root. It runs as the user `limentin`, who has to be able to read what your sites are made of:

| Can't be read | What helps |
|---|---|
| Certificates of `certbot` | The two commands below. A renewed key keeps its group |
| Files or a PHP socket of `www-data` | `sudo usermod --append --groups www-data limentin`, and then `sudo systemctl restart limentin` |
| A log or a cache in a folder of its own | `sudo systemctl edit limentin`, with the lines `[Service]` and `ReadWritePaths=/srv/logs`. The folder has to belong to `limentin` |

```console
$ sudo chgrp --recursive limentin /etc/letsencrypt/live /etc/letsencrypt/archive
$ sudo chmod --recursive g+rX /etc/letsencrypt/live /etc/letsencrypt/archive
$ sudo limentin reload
config 2 is in use…
```

## 3. Compare

The requests of your access log go to both, and all differences are listed:

```console
$ sudo limentin compare https://127.0.0.1:443 https://127.0.0.1:18443 /var/log/nginx/access.log --host shop.example.com
header vary: now also accept-encoding
  because caches have to know that the answer is packed for some clients
  GET /nothing

6 requests: 5 with the same answer, 1 different for a known reason, 0 different
```

`--host` is the site that the log is about. From a log it only sends GET and HEAD, so nothing is bought twice. A difference that you want can go into a file for `--known`. When something isn't as you want it, change `limentin.toml`, `reload` and compare again.

## 4. Switch

Give the gateway the real ports, stop NGINX, and let the gateway use its file:

```console
$ sudo sed --in-place 's/:18080"/:80"/g; s/:18443"/:443"/g' /etc/limentin/limentin.toml
$ sudo systemctl disable --now nginx
…
$ sudo limentin reload
config 3 is in use…
```

<!-- do: the shop is there, over both ports, and also after a restart
sudo systemctl restart limentin && sudo limentin status > /dev/null &&
curl --resolve shop.example.com:443:127.0.0.1 https://shop.example.com/ | grep "The shop" && curl --include --header "Host: shop.example.com" http://127.0.0.1/ | grep "https://shop.example.com/"
-->

If something is wrong after all, this is the way back:

```console
$ sudo systemctl disable --now limentin
…
$ sudo systemctl enable --now nginx
…
```

<!-- do: NGINX is there again
curl --include --resolve shop.example.com:443:127.0.0.1 https://shop.example.com/ | grep "Server: nginx"
-->

What renews certificates and reads logs may still count on NGINX. `certbot --nginx` can't renew anything without it, but the gateway [gets certificates by itself](https.md). The logs are in `/var/log/limentin` now.

## The same words

| NGINX | Here |
|---|---|
| `server` | `virtual_servers` |
| `location` | `routes` |
| `upstream` | `pools` |
| `return`, `rewrite`, `if`, `add_header` | `rules` |
| `map`, `geo` | `tables` |
| `split_clients` | `splits` |
| `limit_req`, `limit_conn` | `limiters` |
| `proxy_cache_path` | `caches` |
| `stream` | `streams` |
| `nginx -t` | `limentin check` |
| `nginx -s reload` | `limentin reload` |
