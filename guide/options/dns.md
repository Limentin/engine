<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[dns]]`

Answers questions of DNS.

- **`name`** (required, text): Its name, for logs and routes.
- **`listen`** (text or list of text): Where it listens, over UDP and TCP. Over TLS, if that address has it. None for one that only answers over HTTPS.
- **`enabled`** (yes or no): With `false`, it answers nothing. Without it: `true`.
- **`zones`** (list of text): Names of the `dns_zones` that it answers for. Without it, all.
- **`pool`** (text): The servers that it asks for everything else.
- **`clients`** (list of text): Networks that may ask for everything else. Without it, those that aren't public.
- **`policies`** (list of text): Names of `policies` whose rules come before its own.
- **`rules`** (list of table): What happens to each question. [Its options](rule.md).
- **`cache`** (table): How long answers are kept.
  - **`memory_mb`** (whole number): How much memory it takes. Without it: `32`.
  - **`least_seconds`** (whole number): At least so long, whatever the answer says. Without it: `0`.
  - **`most_seconds`** (whole number): At most so long. Without it: `86400`.
  - **`stale_seconds`** (whole number): Old answers for so long when no server answers. Without it: `86400`.
- **`same_answers_per_second`** (whole number): The most equal answers to one network over UDP. More are told to come over TCP. Without it: `20`.
- **`answer_timeout_ms`** (whole number): How long a server may take before the next one is asked. Without it: `1000`.
- **`idle_seconds`** (whole number): How long a connection may be silent. Without it: `10`.
- **`connections`** (whole number): The most connections at the same time.
