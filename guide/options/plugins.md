<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[plugins]]`

Code of your own, in a sandbox. The rule `plugin` runs it.

- **`name`** (required, text): Its name, for rules.
- **`file`** (text): The WebAssembly file.
- **`service`** (table): Instead of `file`: a service of yours, which gets requests as JSON.
  - **`pool`** (required, text): The pool with the service.
  - **`path`** (required, text): The path to ask for.
  - **`steps`** (required, list of text): When it is asked: `request`, `answer` or both.
  - **`body_bytes`** (whole number): How much of the body it gets. Without it: `0`.
- **`settings`** (table): Whatever the plugin wants to know.
- **`facts`** (table): What it is told besides the request, such as `{ client = "${client}" }`.
- **`files`** (table): Files that it can read, by the name that it knows them by.
- **`pools`** (list of text): Pools that it can ask.
- **`on_failure`** (one of `pass`, `refuse`): What happens to the request when it fails.
- **`wait_ms`** (whole number): The longest that one step can take, with all that it waits for.
- **`cpu_ms`** (whole number): The longest that one step can compute.
- **`memory_mb`** (whole number): The memory of each copy.
- **`instances`** (whole number): The most copies at the same time.
- **`requests_per_instance`** (whole number): A new copy takes over after so many requests.
- **`table_entries`** (whole number): The most entries in the table that its copies share.
