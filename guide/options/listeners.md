<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[listeners]]`

Options of addresses, such as TLS. An address without any needs no entry.

- **`address`** (required, text): The address, written as in `listen`.
- **`protocol`** (one of `tcp`, `udp`): Whether the options are for TCP, which includes HTTP/3, or for a UDP stream. Without it: `"tcp"`.
- **`interface`** (text): Only the traffic of this network interface, such as `eth0`. Linux only.
- **`proxy_protocol`** (yes or no): Connections begin with a PROXY protocol header, which says who the client is. Only `trusted_proxies` can send one. Without it: `false`.
- **`backlog`** (whole number): How many connections may wait to be accepted.
- **`keepalive`** (yes or no): Whether the system checks if silent clients are still there.
- **`receive_buffer`** (whole number): What the system keeps of what clients send, in bytes.
- **`send_buffer`** (whole number): What the system keeps of what clients get, in bytes.
- **`http2`** (yes or no): HTTP/2. It is on with TLS, and off without.
- **`http3`** (yes or no): HTTP/3. It is on with TLS when it can work. With `true`, it is an error when it can't.
- **`http3_port`** (whole number): The UDP port that clients are told, when something in between changes it.
- **`tls`** (table): TLS, with its certificates.
  - **`certificates`** (required, list of text): Names of `certificates`. The name that a client asks for chooses one, and otherwise it is the first.
  - **`min_version`** (one of `1.2`, `1.3`): The oldest version that a client may use. Without it: `"1.2"`.
  - **`client_certificates`** (table): Asks clients for a certificate.
    - **`authorities`** (required, text): The file with the authorities that sign them, in PEM.
    - **`required`** (yes or no): With `false`, clients without one get in too. Without it: `true`.
    - **`verify`** (yes or no): With `false`, any certificate gets in, and only rules can tell. Without it: `true`.
    - **`revoked`** (text): A file with the certificates that don't count any more, in PEM or DER.
    - **`post_quantum_certificates`** (yes or no): Only certificates that a quantum computer can't fake. Without it: `false`.
  - **`post_quantum`** (one of `preferred`, `required`, `off`): Keys that a quantum computer can't find out. `required` refuses clients that can't, and needs `min_version` 1.3. Without it: `"preferred"`.
  - **`early_data`** (yes or no): Clients that come back send their first GET at once. Somebody who recorded it could send it again, so it only suits what changes nothing. Without it: `false`.
