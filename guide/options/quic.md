<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[quic]`

Options of QUIC, which HTTP/3 runs on.

- **`address_check`** (one of `under-load`, `always`): When new clients have to show that their address is their own, which costs one round trip. Without it: `"under-load"`.
- **`connections_per_client`** (whole number): The most connections of one address, or of one `/64` with IPv6, before that address has to show that it is real. Without it: `256`.
- **`server_id`** (text): The number of this gateway in hexadecimal, for a load balancer for UDP in front of several gateways.
- **`server_id_key`** (text): The key that hides `server_id`, 32 hexadecimal digits. All gateways have the same.
- **`server_id_rotation`** (whole number): Which of up to seven keys this is, while keys are replaced. Without it: `0`.
- **`debug_folder`** (text): A folder that gets one file for each connection, in the format qlog.
