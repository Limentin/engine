<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[forward_proxies]]`

The way out: programs and people inside reach the internet through these.

- **`name`** (required, text): Its name, for logs and metrics.
- **`listen`** (required, text or list of text): Where it listens.
- **`enabled`** (yes or no): With `false`, it takes no connections. Without it: `true`.
- **`protocols`** (list of text): `http`, `socks5` or both. Without it: `["http"]`.
- **`transparent`** (one of `redirect`, `tproxy`): For clients that know nothing of a proxy: how the network brings their connections here. Linux only.
- **`clients`** (required, list of text): Networks that may use it.
- **`passwords`** (text): A file as `htpasswd -B` writes it.
- **`tokens`** (text): The name of `tokens`.
- **`client_certificates`** (yes or no): A certificate of the client is enough too. Without it: `false`.
- **`allow`** (list of table): Where clients may go. Entries that fit add up.
  - **`to`** (required, text or list of text): Names, such as `*.example.com`, or networks.
  - **`ports`** (list of whole number or text): The ports, such as `443` or `"8000-8080"`.
  - **`clients`** (list of text): Only for these networks.
  - **`users`** (list of text): Only for these users.
  - **`private`** (list of text): Networks inside that a name may lead to. Without it, only the public internet.
  - **`udp`** (yes or no): Also UDP, for HTTP/3 and calls. Without it: `false`.
  - **`direct`** (yes or no): Not over `next`. Without it: `false`.
- **`policies`** (list of text): Names of `policies` whose rules come before its own.
- **`rules`** (list of table): What happens to each request. [Its options](rule.md).
- **`source`** (text or list of text): The addresses of this computer that connections leave from.
- **`next`** (table): Another proxy, for everything without `direct`.
  - **`address`** (required, text): Its address.
  - **`tls`** (table): Talks TLS to it.
    - **`name`** (text): The name that the certificate of the server has to have. Without it, it is the one in `address`.
    - **`names`** (list of text): Instead of `name`: one of these is enough.
    - **`authorities`** (text): The file with the authorities that sign the certificates, in PEM. Without it, those of the system count.
    - **`verify`** (yes or no): With `false`, any certificate will do. Somebody in between could then read everything. Without it: `true`.
    - **`certificate`** (text): The file with a certificate that the gateway shows to servers, in PEM.
    - **`key`** (text): The file with its private key, in PEM.
    - **`min_version`** (one of `1.2`, `1.3`): The oldest version that a server may use. Without it: `"1.2"`.
    - **`post_quantum`** (one of `preferred`, `required`, `off`): Keys that a quantum computer can't find out. `required` refuses servers that can't. Without it: `"preferred"`.
    - **`post_quantum_certificates`** (yes or no): Only certificates that a quantum computer can't fake. Without it: `false`.
    - **`alpn`** (list of text): The protocols to offer in the handshake, for a pool of streams.
    - **`start_tls`** (one of `postgres`): How servers want to be asked for TLS, when they don't begin with it.
  - **`user`** (text): The name that the gateway has there.
  - **`password_file`** (text): A file with the password.
- **`connections`** (whole number): The most connections at the same time.
- **`connections_per_second`** (whole number): The most new connections in a second.
- **`connections_per_client`** (whole number): The most connections of one address, or of one `/64` with IPv6. Without it: `1000`.
- **`idle_seconds`** (whole number): A tunnel ends when nothing moved for so long. Without it: `600`.
- **`udp_idle_seconds`** (whole number): The same for UDP. Without it: `120`.
