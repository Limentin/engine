<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[ai]]`

Which AI models clients can ask for, who answers for them, and the budgets.

- **`name`** (required, text): Its name, for routes.
- **`models`** (required, list of table): The models that clients can ask for.
  - **`name`** (required, text): The name that clients use.
  - **`aliases`** (list of text): Other names for it. `gpt-*` stands for all that begin like this.
  - **`when`** (text): Only for requests for which this holds.
  - **`to`** (required, list of table): Who answers. With several, `share` says who gets how much.
    - **`provider`** (required, text): The name of an `ai_providers`.
    - **`model`** (text): The name that the model has there.
    - **`share`** (number): Its share in percent.
    - **`price`** (table): What it costs, for budgets.
      - **`input`** (required, number): Of what goes in.
      - **`cached_input`** (number): Of what goes in and was there already.
      - **`output`** (required, number): Of what comes out.
  - **`otherwise`** (list of table): Who answers when none of `to` can, one after the other.
    - **`provider`** (required, text): The name of an `ai_providers`.
    - **`model`** (text): The name that the model has there.
    - **`share`** (number): Its share in percent.
    - **`price`** (table): What it costs, for budgets.
      - **`input`** (required, number): Of what goes in.
      - **`cached_input`** (number): Of what goes in and was there already.
      - **`output`** (required, number): Of what comes out.
- **`budgets`** (list of table): How much each user may use.
  - **`name`** (required, text): Its name, for logs.
  - **`by`** (required, text): Who is counted apart, such as `${user}`. For `${client}` with IPv6, all addresses of a `/64` are one client.
  - **`when`** (text): Only counts requests for which this holds.
  - **`tokens`** (whole number): So many tokens.
  - **`cost`** (number): So much money.
  - **`per`** (required, one of `minute`, `hour`, `day`, `month`): In what time.
- **`usage_file`** (text): A file that remembers what was used after a restart.
- **`largest_request_bytes`** (whole number): The longest request. Without it: `33554432`.
- **`first_word_seconds`** (whole number): How long somebody may take for the first word before the next one is asked. Without it: `120`.
- **`answer_seconds`** (whole number): How long a whole answer may take. Without it: `600`.
- **`capture_prompts`** (yes or no): Prompts can be in logs and captures. Without it: `false`.
