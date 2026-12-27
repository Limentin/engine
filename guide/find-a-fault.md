# Find a fault

Something doesn't work. The gateway knows a lot about why, and this is where it says so. Here you break something on purpose, with the site from [the last chapter](first-site.md).

| Question | Ask |
|---|---|
| Does everything work? | `limentin status`, or the first page of `limentin console` |
| What would happen with this address? | `limentin explain <address>` |
| What happened with a request? | The access log, with the reason in `why` |
| What do requests look like right now? | `limentin capture` |
| What does the gateway itself say? | `journalctl -u limentin`, or the file of [`[[error_logs]]`](logs.md#what-the-gateway-itself-says-and-errors) |
| Who changed what? | `limentin changes`, `limentin history` |

## A server dies

Stop one of the two servers, and ask a few times:

```console
$ pkill -f 'http.server 3001'
$ curl http://127.0.0.1:18473/
<h1>My shop</h1>
$ curl http://127.0.0.1:18473/
<h1>My shop</h1>
```

Nobody notices, because the gateway asks the other server. But it knows:

```console
$ sudo limentin status | grep 3001
app   127.0.0.1:3001  up     0      1       0       …         1       … Connection refused (os error 111), just now
$ sudo journalctl -u limentin --output cat | grep 3001
pool app: 127.0.0.1:3001: Connection refused (os error 111)
```

`FAILED` counts requests that this server didn't answer, and `WHY` is what went wrong last. It still says `up`: one failure can happen to anybody. After three in a row, the server gets a break of ten seconds.

Better is to ask servers before clients do. Add this to the pool, and reload:

```toml
[[pools]]
name = "app"
servers = ["127.0.0.1:3000", "127.0.0.1:3001"]
health = { path = "/", interval_seconds = 1 }
```

<!-- do: edit
sudo sed -i 's|^servers = .*|&\nhealth = { path = "/", interval_seconds = 1 }|' /etc/limentin/limentin.toml
-->

```console
$ sudo limentin reload
config 4 is in use
$ sleep 2; sudo limentin status | grep 3001
app   127.0.0.1:3001  down …  Connection refused (os error 111)
```

Now it is `down`, and no request goes there until it answers again.

## Nothing works any more

Stop the other one too:

```console
$ pkill -f 'http.server 3000'
$ sleep 5; curl --include http://127.0.0.1:18473/
HTTP/1.1 503 Service Unavailable
…
no server is available
```

What clients get to see says little, because it is nobody's business which servers you have. `explain` says more. It follows a request through the config without sending anything:

```console
$ sudo limentin explain http://127.0.0.1:18473/
virtual server web takes it, because it takes every host that no other one names
virtual server web: rule 1: no: path == '/old'
    path is "/"
virtual server web: rule 2: always
    set the answer header x-gateway to "Limentin"
route / takes the path /
pool app gets GET /
  127.0.0.1:3000 is down: can't connect: Connection refused (os error 111)
  127.0.0.1:3001 is down: can't connect: Connection refused (os error 111)
  no server of it is up
```

| Status | Usual reason |
|---|---|
| 400 | The request can be read in two ways, or a name in it is wrong |
| 404 | No route takes this path |
| 421 | The name in the request isn't one that the certificate of the connection has |
| 429 | A limit |
| 502 | The server broke off, or refused the connection |
| 503 | No server is up, or all are busy |
| 504 | The server took too long |

## Which request was it?

Add a log, reload, and ask for the page:

```toml
[[access_logs]]
file = "/var/log/limentin/access.log"
```

<!-- do: edit
printf '\n[[access_logs]]\nfile = "/var/log/limentin/access.log"\n' | sudo tee -a /etc/limentin/limentin.toml > /dev/null
-->

```console
$ sudo limentin reload
config 5 is in use
$ curl --silent http://127.0.0.1:18473/cart
no server is available
$ sleep 1; sudo tail -1 /var/log/limentin/access.log
{…"path":"/cart",…"status":503,…"why":"no server is available"…}
```

`why` is only there when the gateway answered itself. If a server broke off, it has its address and what went wrong.

## See requests as they are

`capture` waits for the next requests and shows them, with the answers. A condition picks the ones that matter:

```bash
sudo limentin capture "status >= 500" --count 3 --seconds 60
```

Passwords and cookies are hidden. `--bodies` also shows what is inside.

## The config was fine yesterday

```console
$ sudo limentin history
CONFIG  FROM  WHEN
5       file  …
4       file  …
3       file  …
2       file  …
1       file  …
$ sudo limentin return 3
config 6 is in use
```

`return` goes back to an older config at once. The file stays as it is, until you change it or `sudo limentin save` writes the config that is in use into it.

Start the servers again, and all is well:

```console
$ python3 -m http.server 3000 --bind 127.0.0.1 --directory site > /dev/null 2>&1 &
$ sleep 1; curl http://127.0.0.1:18473/
<h1>My shop</h1>
```

## Still no idea?

- **The name leads somewhere else:** `dig +short shop.example.com` has to show the address of the gateway.
- **A firewall is in between:** `sudo ss -ltnp | grep limentin` shows where it listens. If `curl` works on the computer itself but not from outside, it is the firewall.
- **The certificate:** `sudo limentin status` shows who made it and how long it lasts. When the authority says no, the reason is in `journalctl -u limentin`.
- **The server isn't well:** ask it without the gateway, with `curl http://127.0.0.1:3000/`.
