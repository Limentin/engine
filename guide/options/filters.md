<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[filters]]`

Looks for attacks in requests. The rule `filter` turns it on.

- **`name`** (required, text): Its name, for rules.
- **`mode`** (one of `watch`, `block`): Whether it only writes down what it finds, or refuses it. Without it: `"watch"`.
- **`attacks`** (yes or no): The OWASP rules. Without them, only `own_rules` and `api` count. Without it: `true`.
- **`rules_folder`** (text): Instead of the rules that come with the gateway.
- **`own_rules`** (list of text): Files with more rules, in the language of ModSecurity.
- **`level`** (whole number): From 1 to 4. A higher one finds more, and is wrong more often. Without it: `1`.
- **`watch_level`** (whole number): Rules up to this level only write down what they find.
- **`score`** (whole number): Refuses from here on. One sure sign of an attack counts 5. Without it: `5`.
- **`methods`** (list of text): The methods that are fine. Without it: `["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]`.
- **`types`** (list of text): Content types that are fine besides the usual ones.
- **`settings`** (table): Other settings of the rules, such as `max_num_args`.
- **`body_kb`** (whole number): How much of a body it reads. Without it: `1024`.
- **`longer`** (one of `refuse`, `pass`): What happens to a longer one. Without it: `"refuse"`.
- **`wait_ms`** (whole number): The longest that a request waits for the filter. Without it: `5000`.
- **`answers`** (table): Also reads answers, for errors and data that leak out.
  - **`score`** (whole number): Refuses from here on. Without it: `4`.
  - **`body_kb`** (whole number): How much of an answer it reads. Without it: `512`.
- **`api`** (table): Checks requests against the description of an API.
  - **`file`** (required, text): The description, in OpenAPI 3.
  - **`below`** (text): The path that the API is below.
  - **`other_paths`** (one of `refuse`, `pass`): What happens to paths that aren't in it. Without it: `"refuse"`.
- **`except`** (list of table): What isn't an attack. `limentin found` writes these lines.
  - **`rule`** (whole number or text): The number of a rule, or a tag that stands for several. Without it, all rules.
  - **`path`** (text): Only on this path. `*` stands for one part.
  - **`field`** (text): Only in this place, such as `value.password`.
- **`mask`** (list of text): More names of values that the log never shows.
- **`log`** (text): The file that gets a line for each request with a finding, or `console`.
