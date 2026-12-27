<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[certificates]]`

Certificates from files, or ones that the gateway gets by itself.

- **`name`** (required, text): Its name, for `tls`.
- **`certificate`** (text): The file with the certificate and those between it and its authority, in PEM.
- **`key`** (text): The file with the private key, in PEM.
- **`ocsp`** (text): A file with proof that it isn't revoked, in DER.
- **`hosts`** (list of text): Instead of files: the names it is for. The gateway gets it with `acme` and renews it.
- **`serve`** (list of text): The names of clients who get it, whatever it says itself. `*` is everybody.
