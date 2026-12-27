# Logs, numbers and traces

## A line for each request

```toml
[[access_logs]]
file = "/var/log/limentin/access.log"
```

That is JSON, with everything one usually wants to know:

| Field | Is |
|---|---|
| `time`, `id` | When it came, and its number. With the rule `{ headers = { set = { X-Request-Id = "${request_id}" } } }`, the server knows it too |
| `client`, `user` | Who asked |
| `method`, `host`, `path`, `query`, `version` | What for |
| `status`, `bytes`, `ms` | What they got, and how long all of it took |
| `server`, `server_ms` | Which server answered, and how long until it began |
| `why` | Why the gateway answered itself, such as `10.0.0.1:80: Connection refused` |
| `finished` | `no` when the client left before it had everything |
| `referrer`, `agent` | What the browser says about itself |

Passwords, tokens and cookies are masked. Your own fields, or a line of text, can have any of the [values](values.md):

```toml
[[access_logs]]
file = "/var/log/limentin/slow.log"
when = "duration_ms > 1000"
fields = { time = "${time.stamp}", path = "${sent_path}", ms = "${duration_ms}", server = "${server}" }

[[access_logs]]
syslog = "10.0.0.5:514"
line = '${client} ${method} ${sent_target} ${status}'
percent = 10
```

### No request waits for its line

Each log has a thread of its own that writes the lines, many of them together. Requests only hand their line over, so a slow disk doesn't slow anybody down. NGINX is different: the process that serves the requests writes the lines too, and everybody on it waits when the disk is slow.

It has a price. A line is in the file up to 0.2 seconds later, and a crash or a power cut in that moment loses it. When the disk stays too slow and 10,000 lines wait, new ones are lost, and `limentin_log_lines_lost_total` counts them. An ordinary stop loses nothing.

When every line counts, such as for an audit, let the requests wait:

```toml
[[access_logs]]
file = "/var/log/limentin/audit.log"
write = "sync"
```

| Option | Without it | Is |
|---|---|---|
| `write` | `"async"` | `"sync"`: each request writes its own line before it is over. A crash of the gateway loses none, but a slow disk makes the whole gateway slow. After a power cut, the last lines may still be missing, because the system keeps them in memory for a moment |
| `queue` | `10000` | How many lines may wait with `async`. More need more memory |
| `flush_ms` | `200` | The longest that a line waits with `async` |

### Packed while it is written

```toml
[[access_logs]]
file = "/var/log/limentin/access.gz"
gzip = 1
```

`1` is fast and `9` is small. Lines wait up to 5 seconds, because many together get shorter, and `flush_ms` changes that. `zcat` reads the file at any time.

### A file for each site

```toml
[[access_logs]]
file = "/var/log/limentin/${virtual_server}.log"
```

The name can have the same [values](values.md) as a line, such as `${time.date}` for a new file each day. Folders have to be there already. Letters in a value that don't belong in a name become `_`, so that nobody gets into another folder.

Prefer `${virtual_server}` to `${host}`: with `*.example.com`, clients can think of any number of hosts. After 1,000 names in a day, no more files are made, and the lines are counted as lost.

### Syslog

`syslog` is an address, or a socket such as `/dev/log`. `syslog_facility`, `syslog_tag` and `syslog_severity` say how the lines are marked.

### Old files

The packages bring a rule for `logrotate`: every file `/var/log/limentin/*.log` is turned over once a day and kept for two weeks. For a file elsewhere, write one like `/etc/logrotate.d/limentin`. The gateway notices by itself that a file was moved away, and begins a new one.

## Numbers for Prometheus

```toml
[metrics]
listen = "127.0.0.1:9090"
```

`/metrics` has requests, times, errors and open connections by virtual server, pool and server, and what caches, limits and certificates are doing. Everybody who reaches this address can read it, so keep it inside.

Good things to be woken up for:

| When | It means |
|---|---|
| More answers with 5xx than usual | Something behind the gateway is broken |
| A pool without a server that is up | Its site is down |
| A certificate with less than 14 days | It isn't renewed. The log of the gateway says why |

## Traces

```toml
[[pools]]
name = "collector"
servers = ["127.0.0.1:4318"]

[traces]
pool = "collector"
percent = 1
```

The gateway sends OpenTelemetry over HTTP, and passes on the trace that a client brought along.

## What the gateway itself says, and errors

```bash
journalctl --unit limentin --follow
```

It writes when servers go and come back, when a certificate is renewed or can't be, and when a config is used or refused.

With `[[error_logs]]`, this goes where you want, together with a line for each request that failed:

```toml
[[error_logs]]
file = "/var/log/limentin/error.log"
level = "warn"
```

```text
2026-12-27T20:15:04.120Z [error] 10.0.0.1:80: Connection refused (os error 111), client: 192.0.2.7, virtual_server: shop, request: "GET /cart HTTP/1.1", host: "shop.example.com", status: 502, id: 5f0c…
```

A level brings its own messages and all that are worse. The names are those of NGINX:

| `level` | Adds |
|---|---|
| `error` | What failed: a server that doesn't answer, a certificate that isn't renewed, a config that is refused |
| `warn` | Requests that were refused with 403 or 429, and what may become a problem |
| `notice` | What the gateway does, such as new servers and a new config. This is the usual level |
| `info` | Mistakes of clients, such as a request that is too long, and those that got no answer |
| `debug` | A line for every request. That is a lot, so better with `when` |

`crit`, `alert` and `emerg` are there too, but the gateway says nothing with them today. An error that a server answers with, such as its own 500, isn't one of the gateway: it is in the access log, and only `debug` has it here.

One site can have a log of its own, and `when` picks out some requests, such as those of one client while you look for a fault:

```toml
[[error_logs]]
file = "/var/log/limentin/shop-error.log"
level = "error"
virtual_servers = "shop"

[[error_logs]]
file = "/var/log/limentin/debug.log"
level = "debug"
when = "client in ['192.0.2.7']"
json = true
```

- Both only get what is about requests. The log above them, without `virtual_servers`, gets those of the shop too.
- What the gateway says about itself goes to every error log without `virtual_servers`, and to the journal if there is none. To have it in both, add an empty `[[error_logs]]`, which writes to the error output.
- `syslog`, `write`, `queue`, `flush_ms` and `gzip` work as for requests.
- When the start fails, the reason is always in the journal.
