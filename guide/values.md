# Values and conditions

Rules ask about these values, and every text with `${…}` in it can use them: headers, redirects, lines of a log, keys of a limit.

```toml
[[virtual_servers]]
name = "shop"
listen = "0.0.0.0:80"
routes = [{ path = "/", pool = "app" }]
rules = [
  { when = "method == 'POST' and path starts_with '/api/' and client not in ['10.0.0.0/8']", refuse = true },
  { when = "path ~ '^/user/([a-z]+)$'", redirect = "/people?name=${1}&from=${host}" },
]
```

## Conditions

| Write | True when |
|---|---|
| `path == '/a'`, `path != '/a'` | It is, or isn't, the same |
| `status >= 500`, `<`, `<=`, `>` | A number is larger or smaller |
| `path starts_with '/a'`, `ends_with`, `contains` | A part is the same |
| `path ~ '^/item/([0-9]+)$'`, `!~` | A regular expression finds something, or nothing. `${1}` is then what the first brackets caught |
| `method in ['GET', 'HEAD']`, `not in` | It is one of them. For `client`, also networks |
| `query.debug` | There is something |
| `a and b`, `a or b`, `not a`, `( )` | `&&`, `\|\|` and `!` mean the same |

What isn't there is an empty text. Nothing in a condition can fail while the gateway runs: an unknown name or a wrong expression is an error when the config is checked.

`$$` is a dollar in a text.

## About the request

| Value | Is |
|---|---|
| `method`, `host`, `path`, `query` | What was asked for. `path` is cleaned up: `%61` is `a`, `//` is `/` |
| `sent_path`, `sent_target` | The path before any rule changed it, and the same with the query, exactly as the client wrote it |
| `with_query`, `and_query` | The query with a `?` or `&` in front, and nothing when there is none |
| `scheme`, `version`, `protocol` | `https`, `2`, `http`. For streams and calls, `protocol` is `tcp`, `udp` or `webrtc` |
| `header.x-name`, `query.name`, `cookie.name` | One of them. Names of headers are in small letters. A header that was sent twice is one text: `a, b` |
| `json.order.total` | A value of a body in JSON. Asking for it makes the gateway wait for the body |
| `client`, `port` | The address of the client, and the port that it came to |
| `private_link` | The private connection of a cloud that it came through |
| `request_id`, `trace_id`, `random` | Names of this request, and a number from 0 to 4294967295 that stays the same for it |
| `virtual_server`, `route` | Who took the request |

## About who it is

| Value | Is |
|---|---|
| `user` | Who signed in, whichever way |
| `identity.name` | What an identity provider said, after `sign_in` |
| `token.name` | What a token says. Only with the rule `token` has somebody checked it |
| `api_key.plan` | The plan of the key |
| `visitor` | The value of the `visitor_cookie`, which tells browsers apart |
| `tls.client_name`, `tls.client_subject`, `tls.client_serial` | From the certificate of the client |
| `tls.version`, `tls.host`, `tls.alpn`, `tls.post_quantum` | The connection. The last one is `yes` when a quantum computer can't read it later |
| `bot` | The name of a program that is welcome |

## From your config

| Value | Is |
|---|---|
| `table.name` | What this [table](options/tables.md) says |
| `split.name` | The part of this [split](options/splits.md) |
| `counter.name` | How often this [counter](options/counters.md) has counted |
| `filter.result`, `filter.score`, `filter.rules` | What the filter for attacks thinks: `clean`, `found`, `refused` or `unread`, its points, and which rules |

## Time

In UTC: `time.hour` (0 to 23), `time.minute`, `time.weekday` (`mon` to `sun`), `time.date` (`2026-12-27`), `time.stamp` (`2026-12-27T09:30:00.123Z`) and `time.unix` (seconds since 1970).

## About the answer

Rules with these run when the server has answered.

| Value | Is |
|---|---|
| `status`, `answer.x-name` | The status, and a header |
| `server`, `server_ms` | Who answered, and after how many milliseconds |
| `cache` | `hit`, `miss` and so on |
| `refusal` | Why the gateway answered itself |

## Only for logs

| Value | Is |
|---|---|
| `duration_ms`, `bytes_sent`, `bytes_received`, `finished` | How it ended |
| `session.streams`, `session.datagrams`, `session.lost`, `session.end` | A WebTransport session |
| `call.id`, `call.packets`, `call.lost`, `call.late`, `call.jitter_ms`, `call.client_ms`, `call.server_ms`, `call.end` | A WebRTC call |

## Elsewhere

| Value | Is |
|---|---|
| `destination.port` | In a forward proxy: where the client wants to go. The name is in `host` |
| `mqtt.client`, `mqtt.version`, `mqtt.group`, `mqtt.end` | A device |
| `ai.model`, `ai.target`, `ai.provider` | A question to an AI model: what the client asked for, and who answered |
| `ai.tokens_in`, `ai.tokens_cached`, `ai.tokens_out`, `ai.cost`, `ai.first_word_ms` | What it took |
| `mcp.method`, `mcp.name` | A message to a tool |
| `dns.name`, `dns.type`, `dns.client`, `dns.answer`, `dns.from` | A question of DNS |
