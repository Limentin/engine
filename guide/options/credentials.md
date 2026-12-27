<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[credentials]]`

Secrets that the gateway adds for a backend. The rule `credentials` names them.

- **`name`** (required, text): Its name, for rules.
- **`header`** (text): The header that it goes into. Without it: `"authorization"`.
- **`value_file`** (text): A file with a fixed value.
- **`before`** (text): What stands before the value, such as `Bearer `.
- **`user`** (text): Instead: a name, with `password_file`.
- **`password_file`** (text): A file with the password.
- **`token_url`** (text): Instead: where the gateway gets a token, and a new one in time.
- **`client_id`** (text): The name that the gateway has there.
- **`client_secret_file`** (text): A file with its secret.
- **`scopes`** (list of text): What to ask for.
- **`ask`** (table): More words for that request.
- **`authorities`** (text): The file with the authorities that sign the certificate there, in PEM.
