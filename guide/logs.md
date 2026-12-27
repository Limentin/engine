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

A log never makes a request wait. When the disk is too slow, lines are lost instead, and the numbers count how many.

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

## What the gateway itself says

```bash
journalctl --unit limentin --follow
```

It writes when servers go and come back, when a certificate is renewed or can't be, and when a config is used or refused.
