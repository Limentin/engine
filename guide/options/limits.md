<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[limits]`

Limits for the whole gateway.

- **`threads`** (whole number): How many threads work on connections. Without it, one for each processor.
- **`connections`** (whole number): The most open connections of clients on each address. Without it: `10000`.
- **`udp_sessions`** (whole number): The most sessions of UDP streams, all together. Without it: `10000`.
- **`header_timeout_seconds`** (whole number): How long a client may take for the header of a request. Without it: `30`.
- **`connect_timeout_seconds`** (whole number): How long connecting to a server may take. Without it: `5`.
- **`idle_timeout_seconds`** (whole number): How long nothing may move on a connection. Without it: `60`.
- **`shutdown_timeout_seconds`** (whole number): How long open requests may go on when the gateway stops. Without it: `30`.
- **`max_request_bytes`** (whole number): The longest body of a request. 0 is no limit. Without it: `0`.
- **`inspect_bytes`** (whole number): How much of a body rules can see. A longer one is refused when a rule needs it. Without it: `65536`.
- **`buffer_folder`** (text): The folder for answers that wait on disk. Without it, the one of the system for such files.
