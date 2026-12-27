<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[traces]`

Traces for OpenTelemetry.

- **`pool`** (required, text): The pool with the collector.
- **`path`** (text): The path that the collector listens on. Without it: `"/v1/traces"`.
- **`percent`** (number): The share of the requests that get a trace, unless the client brings its own. Without it: `100.0`.
- **`service`** (text): The name of the gateway in the traces. Without it: `"limentin"`.
