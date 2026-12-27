<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[access_logs]]`

Logs about requests, connections and calls.

- **`file`** (text): The file. Once it was moved away, the gateway begins a new one. With values in its name, such as `/var/log/limentin/${virtual_server}.log`, each request goes to the file that fits.
- **`syslog`** (text): Instead of a file: the address of a syslog server, or a socket such as `/dev/log`.
- **`syslog_facility`** (text): The facility for syslog, such as `daemon` or `local7`. Without it: `"local0"`.
- **`syslog_tag`** (text): The name of the program for syslog. Without it: `"limentin"`.
- **`syslog_severity`** (one of `debug`, `info`, `notice`, `warn`, `error`, `crit`, `alert`, `emerg`): The severity for syslog. Without it: `"info"`.
- **`line`** (text): How a line looks, such as `${time.stamp} ${client} ${status}`.
- **`fields`** (table): Instead of `line`: writes JSON, with a text for each field.
- **`when`** (text): Only requests for which this condition holds.
- **`percent`** (number): Only this share of the requests. Without it: `100.0`.
- **`virtual_servers`** (text or list of text): Only these virtual servers, streams, forward proxies and the like. Without it, all.
- **`mask`** (list of text): Names of headers, cookies and values whose content is never written. Without it: `["access_token", "api_key", "apikey", "authorization", "client_secret", "code", "cookie", "id_token", "key", "limentin-call", "passwd", "password", "proxy-authorization", "refresh_token", "secret", "session", "set-cookie", "sig", "signature", "token", "x-amz-security-token", "x-amz-signature", "x-api-key"]`.
- **`sessions`** (table): One line for each visit instead of one for each request.
  - **`by`** (required, text): What tells visitors apart, such as `${visitor}`.
  - **`idle_seconds`** (whole number): A visit is over when nothing came for so long. Without it: `1800`.
  - **`entries`** (whole number): The most visits that are remembered at once. Without it: `100000`.
- **`write`** (one of `async`, `sync`): How it is written. With `async`, a thread of its own does it and no request waits. With `sync`, each request writes its lines by itself before it goes on, so none is lost, but a slow disk makes the gateway slow. Without it: `"async"`.
- **`queue`** (whole number): Only with `async`: the most lines that may wait. When there are more, they are lost and counted. Without it, `10000`.
- **`flush_ms`** (whole number): Only with `async`: the longest that a line waits before it is written, in milliseconds. Without it, `200`, or `5000` with `gzip`.
- **`gzip`** (whole number): Only for files with `async`: packs the lines while they are written, from `1` (fast) to `9` (small). `zcat` reads the file at any time.
