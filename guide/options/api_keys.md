<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[api_keys]]`

Keys for programs. The rule `api_key` checks them.

- **`name`** (required, text): Its name, for rules.
- **`file`** (required, text): The file with the lines that `limentin key` writes.
- **`from`** (text): Where the key is, such as `${query.key}`. Without it, the header `X-API-Key`.
- **`plans`** (table): How much a key may ask for, by the name of its plan.
  - **`requests`** (required, whole number): So many requests.
  - **`per`** (required, one of `minute`, `hour`, `day`, `month`): In what time.
- **`usage_file`** (text): A file that remembers what was used after a restart.
