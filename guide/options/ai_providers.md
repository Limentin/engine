<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[ai_providers]]`

Who has AI models: your own servers, or a company.

- **`name`** (required, text): Its name, for `to` and `otherwise`.
- **`pool`** (required, text): The pool with its servers.
- **`speaks`** (one of `openai`, `anthropic`): Whose words it understands. The gateway translates. Without it: `"openai"`.
- **`key_file`** (text): A file with the key that the gateway adds.
- **`base_path`** (text): What stands before `/chat/completions` there. Without it: `"/v1"`.
- **`load_path`** (text): Where its servers say how busy they are, such as `/metrics`.
- **`pass_headers`** (list of text): Headers of clients that may go on to it.
