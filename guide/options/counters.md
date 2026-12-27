<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[counters]]`

Counts events, such as wrong passwords. Rules ask with `counter.<name>`.

- **`name`** (required, text): Its name, for rules.
- **`by`** (required, text): What is counted apart, such as `${client}`. With IPv6, all addresses of a `/64` are one client.
- **`seconds`** (required, whole number): The time that is looked at.
- **`entries`** (whole number): The most clients that are remembered. Without it: `100000`.
