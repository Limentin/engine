<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[tokens]]`

Whose tokens count. The rule `token` checks them.

- **`name`** (required, text): Its name, for rules.
- **`issuer`** (required, text): Who makes them, letter by letter as in the token.
- **`audience`** (text or list of text): Whom they are for. Without it, tokens for other services count too.
- **`keys_file`** (text): A file with the public keys, as JWKS.
- **`keys_url`** (text): The address of the public keys. Without any of the three, the issuer says where they are.
- **`secret_file`** (text): A file with a shared secret, for HS256.
- **`algorithms`** (text or list of text): Only signatures of these kinds, such as `ES256` or `ML-DSA-65`.
- **`type`** (text): Only tokens with this `typ`, such as `at+jwt`.
- **`from`** (text): Where the token is, such as `${cookie.token}`. Without it, `Authorization: Bearer`.
- **`user`** (text): Which value of the token is `user`. Without it: `"sub"`.
- **`leeway_seconds`** (whole number): How far clocks may be apart. Without it: `30`.
- **`authorities`** (text): The file with the authorities that sign the certificate of the issuer, in PEM.
