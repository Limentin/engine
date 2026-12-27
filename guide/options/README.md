<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# Every option

What can stand in the config, one page for each setting.

| Setting | Is for |
|---|---|
| [`virtual_servers`](virtual_servers.md) | Sites and APIs: the addresses where clients come in with HTTP, and where each path goes. |
| [`streams`](streams.md) | TCP and UDP that isn't HTTP, such as a database, DNS or a game. |
| [`forward_proxies`](forward_proxies.md) | The way out: programs and people inside reach the internet through these. |
| [`mqtt`](mqtt.md) | Connected devices that speak MQTT, and their brokers. |
| [`dns`](dns.md) | Answers questions of DNS. |
| [`dns_zones`](dns_zones.md) | Zones of DNS that this gateway answers for. |
| [`sites`](sites.md) | The places where a service runs, for names in DNS that lead to one that works. |
| [`ai_providers`](ai_providers.md) | Who has AI models: your own servers, or a company. |
| [`ai`](ai.md) | Which AI models clients can ask for, who answers for them, and the budgets. |
| [`mcp`](mcp.md) | Tools that AI models can call. |
| [`pools`](pools.md) | The servers behind the gateway. Those of one pool stand in for each other. |
| [`listeners`](listeners.md) | Options of addresses, such as TLS. An address without any needs no entry. |
| [`certificates`](certificates.md) | Certificates from files, or ones that the gateway gets by itself. |
| [`acme`](acme.md) | Where the gateway gets certificates by itself. |
| [`trusted_proxies`](trusted_proxies.md) | Networks of proxies in front of the gateway. Only they are believed when they say who the client is. |
| [`cookie_secret_file`](cookie_secret_file.md) | A file with the secret that protects the cookies of the gateway. Several gateways need the same one. |
| [`limits`](limits.md) | Limits for the whole gateway. |
| [`webrtc`](webrtc.md) | Calls between browsers and media servers. |
| [`quic`](quic.md) | Options of QUIC, which HTTP/3 runs on. |
| [`admin`](admin.md) | The config API, and who may use it. |
| [`cluster`](cluster.md) | Other gateways that share the config and the work with this one. |
| [`policies`](policies.md) | Rules with a name, to use in several places. |
| [`tables`](tables.md) | Tables that answer one text with another. Rules ask them with `table.<name>`. |
| [`splits`](splits.md) | Shares visitors out, such as for trying a new design. Rules ask with `split.<name>`. |
| [`counters`](counters.md) | Counts events, such as wrong passwords. Rules ask with `counter.<name>`. |
| [`limiters`](limiters.md) | How much each client may ask for. The rule `limit` uses them. |
| [`plugins`](plugins.md) | Code of your own, in a sandbox. The rule `plugin` runs it. |
| [`caches`](caches.md) | Room for answers that are kept. The rule `cache` uses it. |
| [`tokens`](tokens.md) | Whose tokens count. The rule `token` checks them. |
| [`sign_ins`](sign_ins.md) | Identity providers where people sign in. The rule `sign_in` sends them there. |
| [`api_keys`](api_keys.md) | Keys for programs. The rule `api_key` checks them. |
| [`credentials`](credentials.md) | Secrets that the gateway adds for a backend. The rule `credentials` names them. |
| [`filters`](filters.md) | Looks for attacks in requests. The rule `filter` turns it on. |
| [`bots`](bots.md) | Keeps out programs that nobody invited. The rule `bots` turns it on. |
| [`plugin_signers`](plugin_signers.md) | Files with public keys. With them, every plugin needs a signature. |
| [`access_logs`](access_logs.md) | Logs about requests, connections and calls. |
| [`error_logs`](error_logs.md) | What the gateway says about its own work, and why requests failed. Without any, only the former goes to the error output. |
| [`metrics`](metrics.md) | Numbers for Prometheus. |
| [`traces`](traces.md) | Traces for OpenTelemetry. |
| [A rule](rule.md) | Something that happens to a request, an answer or a connection. Without `when`, it always does. |
