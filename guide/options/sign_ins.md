<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[sign_ins]]`

Identity providers where people sign in. The rule `sign_in` sends them there.

- **`name`** (required, text): Its name, for rules.
- **`issuer`** (required, text): The address of the provider, letter by letter as it writes it.
- **`client_id`** (required, text): The name that the gateway has there.
- **`client_secret_file`** (text): A file with its secret.
- **`scopes`** (list of text): What to ask the provider for. Without it: `["openid", "profile", "email"]`.
- **`ask`** (table): More words for the page of the provider, such as `{ prompt = "login" }`.
- **`path`** (text): The path that the gateway keeps for itself. The provider sends people back to `<path>/done`. Without it: `"/.sign-in"`.
- **`cookie`** (text): The name of the cookie. Without it: `"sign-in"`.
- **`user`** (text): Which value of the provider is `user`. Without it: `"sub"`.
- **`user_info`** (yes or no): Asks the provider for more values. Without it: `false`.
- **`idle_minutes`** (whole number): A session ends when nobody used it for so long. Without it: `480`.
- **`longest_hours`** (whole number): Any session ends after so long. Without it: `24`.
- **`sessions`** (whole number): The most sessions. Without it: `100000`.
- **`pass_token`** (yes or no): The server gets the token of the user. Without it: `false`.
- **`authorities`** (text): The file with the authorities that sign the certificate of the provider, in PEM.
