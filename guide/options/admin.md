<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[admin]`

The config API, and who may use it.

- **`socket`** (text): The Unix socket that `limentin status` and the other commands use.
- **`users`** (list of table): Who may use the API through a route with `admin = true`.
  - **`name`** (required, text): The name, as the rules of the route find it out.
  - **`role`** (required, one of `viewer`, `operator`, `admin`): A viewer only looks. An operator also drains servers, changes tables, purges and signs people out. An admin also changes the config.
- **`change_log`** (text): A file that gets a line for each change, and for each that was refused.
