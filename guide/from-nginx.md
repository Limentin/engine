# Coming from NGINX

The gateway can read your `nginx.conf`, tell you what became of each line, and compare both with real requests before you switch.

## 1. Translate it

```bash
sudo limentin import /etc/nginx/nginx.conf limentin.toml --port 80=18080 --port 443=18443
```

This writes `limentin.toml`, whose comments say which line each part comes from, and `limentin.md`, a report with every line in one of four groups. Read the last two:

| Group | Means |
|---|---|
| Translated | The gateway does the same |
| Not needed | It does that by itself |
| **Translated with a difference** | The report says what is different |
| **Not translated** | The report says why, and what to do instead |

Where a check of who may come in couldn't be translated, everybody gets a 501, so nothing is open by mistake.

Lua, `uwsgi_pass`, `sub_filter` and modules for images aren't translated. Most Lua is a [rule](routes-and-rules.md) or a [plugin](plugins.md) here.

## 2. Run it next to NGINX

With the ports above, both can run at the same time:

```bash
sudo limentin run limentin.toml
```

## 3. Compare

The requests of your access log go to both, and all differences are listed:

```bash
limentin compare http://127.0.0.1:80 http://127.0.0.1:18080 /var/log/nginx/access.log --host shop.example.com
```

From a log it only sends GET and HEAD, so nothing is bought twice. A difference that you want can go into a file for `--known`.

## 4. Switch

Import it again without `--port`, check it, stop NGINX and start the gateway:

```bash
sudo limentin import /etc/nginx/nginx.conf /etc/limentin/new.toml
sudo mv /etc/limentin/new.toml /etc/limentin/limentin.toml
sudo chown limentin: /etc/limentin/limentin.toml
sudo systemctl disable --now nginx
sudo limentin reload
```

If something is wrong, `sudo limentin return 1` lets go of the ports, and `sudo systemctl enable --now nginx` is the way back.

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
