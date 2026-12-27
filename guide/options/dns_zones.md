<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[dns_zones]]`

Zones of DNS that this gateway answers for.

- **`name`** (required, text): The name, such as `shop.example`.
- **`name_servers`** (list of text): The names of all servers that answer for it.
- **`contact`** (text): Who takes care of it, such as `hostmaster@shop.example`.
- **`seconds`** (whole number): How long others may keep an answer that says nothing about it. Without it: `3600`.
- **`file`** (text): A zone file.
- **`records`** (text): Instead: the lines of a zone file.
- **`names`** (list of table): Names that lead to `sites`.
  - **`name`** (required, text): The name in the zone. `@` is the zone itself.
  - **`sites`** (required, list of text or table): The sites. The name of one is enough.
    - **`site`** (required, text): The name of a `sites`.
    - **`when`** (text): For whom, such as `table.continent == 'EU'`.
    - **`weight`** (whole number): How much it gets compared with the others. Without it: `1`.
    - **`group`** (whole number): Sites with a higher number only help when all with a lower one are gone. Without it: `0`.
  - **`seconds`** (whole number): How long others may keep the answer. Without it: `30`.
  - **`https`** (list of text): Protocols for an HTTPS record, such as `h3` and `h2`.
  - **`answers`** (whole number): How many sites one answer names. Without it: `1`.
  - **`stay`** (yes or no): A network keeps its site for as long as nothing changes. Without it: `false`.
