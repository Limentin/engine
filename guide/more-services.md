# AI models, devices and the way out

## One address for all AI models

```toml
[[ai_providers]]
name = "own"
pool = "own"

[[ai_providers]]
name = "outside"
pool = "outside"
speaks = "anthropic"
key_file = "/etc/limentin/secret"

[[pools]]
name = "own"
servers = ["10.0.0.11:8000", "10.0.0.12:8000"]

[[pools]]
name = "outside"
servers = ["api.anthropic.com:443"]
tls = {}

[[api_keys]]
name = "programs"
file = "/etc/limentin/keys"
from = "${header.authorization}"

[[ai]]
name = "models"
usage_file = "/var/lib/limentin/models.json"

[[ai.models]]
name = "chat"
to = [{ provider = "own", model = "qwen3-32b" }]
otherwise = [{ provider = "outside", model = "claude-opus-5-6" }]

[[ai.budgets]]
name = "each-day"
by = "${user}"
tokens = 2_000_000
per = "day"

[[virtual_servers]]
name = "models"
listen = "0.0.0.0:80"
rules = [{ api_key = "programs" }]
routes = [{ path = "/v1", ai = "models" }]
```

Programs ask for `chat` as they would ask OpenAI, and the gateway translates for a provider that speaks another language. When your own servers fail or are full, `otherwise` answers. Whoever has used up a budget gets a 429. Your programs never see the key of the provider.

Tools for models, over the Model Context Protocol, go through a route with [`mcp`](options/mcp.md). It decides who may use which tool.

## Devices with MQTT

```toml
[[mqtt]]
name = "plant"
listen = "0.0.0.0:8883"
pool = "brokers"
passwords = "/etc/limentin/people"

[[mqtt.groups]]
name = "sensors"
when = 'mqtt.client ~ "^sensor-"'
publish = ["plant/${mqtt.client}/#"]
subscribe = ["plant/${mqtt.client}/commands"]
messages_per_second = 10

[[pools]]
name = "brokers"
servers = ["10.0.0.11:1883", "10.0.0.12:1883"]
health = { mqtt = true }

[[listeners]]
address = "0.0.0.0:8883"
tls = { certificates = ["site"] }
```

A sensor can only write below its own name, however much its broker would allow. Without a group that fits, a device doesn't get in.

## The way out

Programs that may only reach certain places on the internet:

```toml
[[forward_proxies]]
name = "programs"
listen = "10.0.0.5:3128"
clients = ["10.0.0.0/8"]

[[forward_proxies.allow]]
to = ["*.crates.io", "*.githubusercontent.com"]

[[access_logs]]
virtual_servers = ["programs"]
file = "/var/log/limentin/way-out.log"
line = '${time.stamp} ${client} ${host}:${destination.port} ${status} ${refusal}'
```

They use it with `HTTPS_PROXY=http://10.0.0.5:3128`. What isn't allowed is refused, and addresses inside of your network are always refused, unless `private` names them. The gateway sees which site it is, but not what is said there.
