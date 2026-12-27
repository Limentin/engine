<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[acme]`

Where the gateway gets certificates by itself.

- **`folder`** (required, text): The folder where it keeps the certificates and its account.
- **`terms_agreed`** (required, yes or no): You agree with the terms of the authority.
- **`contact`** (text): Where the authority can write to, such as `mailto:admin@example.com`.
- **`directory`** (text): The address of the authority. Without it: `"https://acme-v02.api.letsencrypt.org/directory"`.
- **`authorities`** (text): A file with the authorities to trust when talking to it, for tests.
- **`dns_command`** (text): A program that changes DNS, for names with a star. It runs as `<command> add|remove <name> <value>`.
- **`dns_seconds`** (whole number): How long to wait after such a change. Without it: `30`.
