<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[splits]]`

Shares visitors out, such as for trying a new design. Rules ask with `split.<name>`.

- **`name`** (required, text): Its name, for rules.
- **`by`** (required, text): What tells visitors apart, such as `${visitor}`.
- **`parts`** (required, list of table): The parts.
  - **`value`** (required, text): What rules see.
  - **`percent`** (number): Its share.
  - **`weight`** (whole number): Instead of percent: how much compared with the others.
