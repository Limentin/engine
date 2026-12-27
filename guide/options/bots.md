<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[bots]]`

Keeps out programs that nobody invited. The rule `bots` turns it on.

- **`name`** (required, text): Its name, for rules.
- **`known`** (list of table): Programs that are welcome, such as search engines.
  - **`name`** (required, text): Its name, for logs.
  - **`agent`** (required, text): What its `User-Agent` has in it.
  - **`networks`** (list of text): The networks that it comes from. Whoever has the name but not the address is refused.
  - **`files`** (list of text): Files with these networks, as search engines publish them.
- **`challenge`** (yes or no): Everybody else gets a page once whose script solves a riddle. Without it: `true`.
- **`work_bits`** (whole number): How hard the riddle is. Each one more doubles the work. Without it: `16`.
- **`hours`** (whole number): How long the answer counts. Without it: `24`.
- **`cookie`** (text): The name of the cookie with the answer. Without it: `"visit"`.
