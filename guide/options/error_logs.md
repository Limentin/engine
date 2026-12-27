<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[error_logs]]`

What the gateway says about its own work, and why requests failed. Without any, only the former goes to the error output.

- **`file`** (text): The file. Once it was moved away, the gateway begins a new one. Without a file and `syslog`, it is the error output.
- **`syslog`** (text): Instead of a file: the address of a syslog server, or a socket such as `/dev/log`.
- **`syslog_facility`** (text): The facility for syslog, such as `daemon` or `local7`. Without it: `"local0"`.
- **`syslog_tag`** (text): The name of the program for syslog. Without it: `"limentin"`.
- **`level`** (one of `debug`, `info`, `notice`, `warn`, `error`, `crit`, `alert`, `emerg`): Only messages that matter at least this much. `error` has what failed, `warn` also what was refused by a limit or a rule, `notice` also what the gateway does, `info` also mistakes of clients, and `debug` a line for every request. Without it: `"notice"`.
- **`json`** (yes or no): With `true`, each message is an object of JSON. Without it: `false`.
- **`virtual_servers`** (text or list of text): Only requests for these virtual servers, streams, forward proxies and the like. Without it, all of them, and what the gateway says about itself.
- **`when`** (text): Only requests for which this condition holds, such as `client in ['10.0.0.0/8']`. It doesn't count for what the gateway says about itself.
- **`write`** (one of `async`, `sync`): How it is written. With `async`, a thread of its own does it and no request waits. With `sync`, each request writes its lines by itself before it goes on, so none is lost, but a slow disk makes the gateway slow. Without it: `"async"`.
- **`queue`** (whole number): Only with `async`: the most lines that may wait. When there are more, they are lost and counted. Without it, `10000`.
- **`flush_ms`** (whole number): Only with `async`: the longest that a line waits before it is written, in milliseconds. Without it, `200`, or `5000` with `gzip`.
- **`gzip`** (whole number): Only for files with `async`: packs the lines while they are written, from `1` (fast) to `9` (small). `zcat` reads the file at any time.
