<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[mcp]]`

Tools that AI models can call.

- **`name`** (required, text): Its name, for routes.
- **`pool`** (required, text): The pool with the servers that have the tools.
- **`tools`** (list of table): Who may use which. The first that fits counts.
  - **`when`** (text): For whom, such as `user == 'research'`.
  - **`allow`** (list of text): The tools, such as `read_*`.
  - **`deny`** (list of text): Tools of these that are left out.
- **`largest_message_bytes`** (whole number): The longest message. Without it: `33554432`.
