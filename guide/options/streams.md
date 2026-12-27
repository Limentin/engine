<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[streams]]`

TCP and UDP that isn't HTTP, such as a database, DNS or a game.

- **`name`** (required, text): Its name, for logs, metrics and the API.
- **`listen`** (required, text or list of text): Where it listens, such as `0.0.0.0:5432`, or a range such as `0.0.0.0:6000-6099`.
- **`protocol`** (one of `tcp`, `udp`): What it carries. Without it: `"tcp"`.
- **`enabled`** (yes or no): With `false`, it takes no connections. Without it: `true`.
- **`hosts`** (list of text): Only for clients that ask for one of these names in their TLS handshake.
- **`pass_tls`** (yes or no): With `true`, nobody opens the TLS of the client on the way. Without it: `false`.
- **`start_tls`** (one of `postgres`): How clients ask for TLS, when they don't begin with it.
- **`alpn`** (list of text): The protocols that it offers in the TLS handshake.
- **`pool`** (text): Where connections go when no rule says otherwise.
- **`policies`** (list of text): Names of `policies` whose rules come before its own.
- **`rules`** (list of table): What happens to each new connection. [Its options](rule.md).
- **`keep_port`** (yes or no): With a range of ports: servers get each connection on the port that the client chose. Without it: `false`.
- **`idle_seconds`** (whole number): How long nothing may move before the gateway ends it.
- **`connections`** (whole number): The most connections or sessions at the same time.
- **`connections_per_second`** (whole number): The most new connections in a second.
- **`answers`** (whole number): For UDP: how many datagrams answer one question. 1 for DNS.
- **`answer_timeout_ms`** (whole number): For UDP with `answers`: how long a server may take before the next one is asked.
