<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[limiters]]`

How much each client may ask for. The rule `limit` uses them.

- **`name`** (required, text): Its name, for the rule `limit`.
- **`by`** (required, text): Who is counted apart, such as `${client}` or `${user}`. With IPv6, all addresses of a `/64` are one client.
- **`requests`** (whole number): So many requests in `seconds`.
- **`seconds`** (whole number): The time for `requests`. Without it: `1`.
- **`burst`** (whole number): So many more at once after a break. Without it: `0`.
- **`concurrent`** (whole number): The most requests at the same time.
- **`bytes_per_second`** (whole number): How fast answers go out.
- **`status`** (whole number): What the others get. Without it: `429`.
- **`dry_run`** (yes or no): Only writes down whom it would refuse. Without it: `false`.
- **`entries`** (whole number): The most clients that are remembered. Without it: `100000`.
