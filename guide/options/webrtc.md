<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[webrtc]]`

Calls between browsers and media servers.

- **`name`** (required, text): Its name, for routes.
- **`listen`** (required, text): The UDP address where media comes in.
- **`public`** (text or list of text): Where clients find that address, when it is another one.
- **`calls`** (whole number): The most calls at the same time. Without it: `10000`.
- **`calls_per_client`** (whole number): The most calls from one address, or from one `/64` with IPv6. Without it: `100`.
- **`paths_per_call`** (whole number): The most addresses that a client may use for one call. Without it: `8`.
- **`silence_seconds`** (whole number): A call is over when nothing came from its client for so long. Without it: `60`.
- **`relay`** (table): For networks without UDP: carries the packets over TLS.
  - **`listen`** (required, text or list of text): The address, which can be the one of a virtual server with TLS.
  - **`urls`** (required, text or list of text): What clients are told, such as `turns:calls.example.com:443?transport=tcp`.
  - **`secret_file`** (text): A file with the secret for the passwords. Without it, the gateway makes one.
  - **`lifetime_seconds`** (whole number): How long a password counts. Without it: `86400`.
