# Code of your own

When rules aren't enough, a plugin can look at requests and answers and change them. It is a WebAssembly file, written in Rust or any language that makes one, and runs in a sandbox inside the gateway: it can't read files, open connections or use more memory and time than the config allows. If it crashes, that is the end of one request, not of the gateway.

```toml
[[plugins]]
name = "new-address"
file = "/var/lib/limentin/replace_text.wasm"
settings = { replace = [{ find = "http://old.example.com", with = "https://example.com" }] }
cpu_ms = 100
memory_mb = 64

[[virtual_servers]]
name = "site"
listen = "0.0.0.0:80"
routes = [{ path = "/", pool = "app" }]
rules = [{ when = "path starts_with '/pages/'", plugin = "new-address" }]
```

`on_failure = "pass"` lets a request go on without the plugin when it fails. Without that line, the client gets an error, because the plugin could be there to protect something.

Some are ready to use in the repository [plugins](https://github.com/Limentin/plugins): replacing text, gRPC for browsers, and JSON for gRPC servers. Its README shows how to write your own, which takes about 20 lines for the smallest one.

Instead of a file, a plugin can also be a service of yours that the gateway asks over gRPC (`service`). That is slower, but it can do anything.

To be sure that a file comes from you, sign it, and name your public keys in `plugin_signers`. Then the gateway refuses every other one.
