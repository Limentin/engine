<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[access_logs]]`

Logs about requests, connections and calls.

- **`file`** (text): The file. After it was moved away, `kill -HUP` starts a new one.
- **`syslog`** (text): Instead of a file: the address of a syslog server.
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
