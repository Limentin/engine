<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[sites]]`

The places where a service runs, for names in DNS that lead to one that works.

- **`name`** (required, text): Its name, for `dns_zones`.
- **`addresses`** (required, list of text): Its public addresses.
- **`pools`** (list of text): It works while there is a server in all of these.
- **`gateways`** (list of text): The gateways that stand there and say so. Without any, this gateway looks by itself.
- **`enabled`** (yes or no): With `false`, nobody is sent there. Without it: `true`.
