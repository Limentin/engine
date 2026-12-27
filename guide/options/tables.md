<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[tables]]`

Tables that answer one text with another. Rules ask them with `table.<name>`.

- **`name`** (required, text): Its name, for rules.
- **`by`** (required, text): What to look up, such as `${path}`.
- **`kind`** (one of `text`, `network`, `range`, `place`): What the entries are: texts, networks, ranges such as `100-199`, or places from a MaxMind file. Without it: `"text"`.
- **`ignore_case`** (yes or no): Takes `A` and `a` for the same. Without it: `false`.
- **`entries`** (table): The entries.
- **`patterns`** (list of table): Regular expressions, for what isn't in `entries`.
  - **`matches`** (required, text): The expression.
  - **`value`** (required, text): The answer. `${1}` is what the first pair of brackets found.
- **`file`** (text): A file with more entries, or the MaxMind file.
- **`value`** (text): For places: which value of the file, such as `country.iso_code`.
- **`default`** (text): The answer for everything else.
