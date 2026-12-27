# Put a site behind it

First one to try things out, on this computer only. You need the [installed gateway](install.md) and Python, which is there on most systems.

## A site to begin with

Two servers with the same page, so that there is something to choose from:

```console
$ mkdir site
$ echo '<h1>My shop</h1>' > site/index.html
$ python3 -m http.server 3000 --bind 127.0.0.1 --directory site > /dev/null 2>&1 &
$ python3 -m http.server 3001 --bind 127.0.0.1 --directory site > /dev/null 2>&1 &
```

## The config

`limentin new` lists configs for common setups. `first` is the smallest one:

```console
$ sudo limentin new first /etc/limentin/limentin.toml to=127.0.0.1:3000 to=127.0.0.1:3001
the config is good
/etc/limentin/limentin.toml is written. Have a look at it, and then: limentin reload
```

This is what it wrote, without the comments:

```toml
[[pools]]
name = "app"
servers = ["127.0.0.1:3000", "127.0.0.1:3001"]

[[virtual_servers]]
name = "web"
listen = "127.0.0.1:18473"
routes = [{ path = "/", pool = "app" }]

[admin]
socket = "/run/limentin/admin.sock"
```

The virtual server `web` is what clients see. Every path goes to the pool `app`, whose two servers take turns. `[admin]` is how the commands reach the gateway.

Use it, and ask for the page:

```console
$ sudo limentin reload
config 2 is in use
$ curl http://127.0.0.1:18473/
<h1>My shop</h1>
```

## Look at it

```console
$ curl --silent --output /dev/null http://127.0.0.1:18473/
$ sudo limentin status
config 2

VIRTUAL SERVER  PROTOCOL  STATE  ACTIVE  REQUESTS  REFUSED  LISTENS ON
web             http      up     0       2         0        127.0.0.1:18473

POOL  SERVER          STATE  GROUP  WEIGHT  ACTIVE  REQUESTS  FAILED  MS …
app   127.0.0.1:3000  up     0      1       0       1         0 …
app   127.0.0.1:3001  up     0      1       0       1         0 …
```

`sudo limentin console` shows the same in a browser, and more: live traffic, certificates, every setting with its description, and what changed when. It prints an address to open, and works until you press Ctrl-C.

## Change it

Open `/etc/limentin/limentin.toml` in an editor and give the virtual server a rule:

```toml
[[virtual_servers]]
name = "web"
listen = "127.0.0.1:18473"
routes = [{ path = "/", pool = "app" }]
rules = [
  { when = "path == '/old'", redirect = "/new" },
  { answer_headers = { set = { X-Gateway = "Limentin" } } },
]
```

<!-- do: edit
sudo sed -i "s|^routes = .*|&\nrules = [{ when = \"path == '/old'\", redirect = \"/new\" }, { answer_headers = { set = { X-Gateway = \"Limentin\" } } }]|" /etc/limentin/limentin.toml
-->

A reload checks the file first. When something is wrong with it, the gateway goes on with what it has, and says what is wrong.

```console
$ sudo limentin reload
config 3 is in use
$ curl --silent --include http://127.0.0.1:18473/ | grep -i x-gateway
x-gateway: Limentin
$ curl --silent --include http://127.0.0.1:18473/old | grep -i location
location: /new
```

## A real site with HTTPS

For this you need a computer that the internet can reach on the ports 80 and 443, and a name that leads to it, such as `shop.example.com`.

```bash
sudo cp /etc/limentin/limentin.toml /etc/limentin/limentin.toml.before
sudo rm /etc/limentin/limentin.toml
sudo limentin new site /etc/limentin/limentin.toml \
  host=shop.example.com to=127.0.0.1:3000 contact=you@example.com
sudo limentin check /etc/limentin/limentin.toml
sudo limentin reload
```

The gateway now asks Let's Encrypt for a certificate, which takes a few seconds, and renews it in time. `sudo limentin status` shows how many days it has left. Everybody who comes with `http://` is sent to `https://`, each client may ask 100 times a second, and a server that stops answering `/` gets nothing until it is well again.

`contact` is where Let's Encrypt can write to. With `terms_agreed = true` you agree to [its terms](https://letsencrypt.org/repository/).

Next: [find a fault](find-a-fault.md).
