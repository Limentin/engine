# Decide who comes in

Each of these is a rule. Whoever has no right to come in gets the status 401 or 403, and your server never hears of them. Afterwards rules, logs and your server can know who it is, as `${user}`.

| Who | Rule |
|---|---|
| Only some networks | `{ when = "client not in ['10.0.0.0/8']", refuse = true }` |
| People with a name and a password | `password` |
| People who sign in with your identity provider | `sign_in` |
| Programs with a key | `api_key` |
| Programs with a signed token (JWT) | `token` |
| Whoever has a link | `signed_link` |
| Computers with a certificate | [`client_certificates`](https.md#clients-that-need-a-certificate) |
| Somebody that a service of yours knows | `ask` |

## Names and passwords

```bash
sudo apt-get install apache2-utils
sudo htpasswd -B -c /etc/limentin/people ann
sudo chown limentin /etc/limentin/people
```

<!-- in: virtual_servers -->

```toml
rules = [{ when = "path starts_with '/staff'", password = { file = "/etc/limentin/people" } }]
routes = [{ path = "/", pool = "app" }]
```

## Sign in with an identity provider

Any provider with OpenID Connect works, such as Keycloak, Entra ID, Google or Okta. Tell it that `https://wiki.example.com/.sign-in/done` is an address to come back to, and it gives you a client ID and a secret.

```toml
[[sign_ins]]
name = "staff"
issuer = "https://id.example.com"
client_id = "wiki"
client_secret_file = "/etc/limentin/secret"
user = "email"

[[virtual_servers]]
name = "wiki"
listen = "0.0.0.0:80"
hosts = ["wiki.example.com"]
routes = [{ path = "/", pool = "app" }]
rules = [
  { sign_in = "staff", headers = { set = { X-User = "${user}", X-Team = "${identity.team}" } } },
  { when = "path starts_with '/admin' and identity.team != 'it'", answer = { status = 403, text = "only for IT" } },
]
```

The application needs no sign-in of its own: it reads `X-User`, and nobody else can set that header. `limentin sign-out staff ann@example.com` ends all sessions of somebody at once.

**The application must only be reachable through the gateway.** Whoever reaches it directly can write any name into that header.

## Keys for programs

`limentin key` makes a key, shows it once, and adds a line to the file. Only the hash of the key is in there, so a stolen file is no use to anybody.

```bash
sudo limentin key partner-one small --file /etc/limentin/keys
```

```toml
[[api_keys]]
name = "partners"
file = "/etc/limentin/keys"
usage_file = "/var/lib/limentin/partners.json"

[api_keys.plans]
small = { requests = 1000, per = "day" }
large = { requests = 1_000_000, per = "month" }

[[virtual_servers]]
name = "api"
listen = "0.0.0.0:80"
routes = [{ path = "/", pool = "api" }]
rules = [{ api_key = "partners" }]
```

Clients send the key in the header `X-API-Key`. `from` in `api_keys` takes it from somewhere else.

## Tokens

```toml
[[tokens]]
name = "api"
issuer = "https://id.example.com"
audience = "https://api.example.com"

[[virtual_servers]]
name = "api"
listen = "0.0.0.0:80"
routes = [{ path = "/", pool = "api" }]
rules = [
  { token = "api" },
  { when = "path starts_with '/orders' and token.role != 'buyer'", answer = { status = 403, text = "only for buyers" } },
]
```

The gateway gets the keys of the issuer by itself. `audience` refuses tokens that were made for another service. Without the rule `token`, `token.role` is only what somebody claims.

## Links that end

```bash
limentin sign /etc/limentin/secret https://example.com/files/report.pdf 60
```

<!-- in: virtual_servers -->

```toml
rules = [{ when = "path starts_with '/files/'", signed_link = { secret_file = "/etc/limentin/secret" } }]
routes = [{ path = "/", pool = "app" }]
```

The link works for 60 minutes, and only with this address.

## Browsers

- `{ cors = { origins = ["https://app.example.com"] } }` says which other websites may read answers.
- `{ csrf = {} }` refuses forms that another website sends in the name of your visitor.
- `{ security_headers = {} }` adds what every page should have.
