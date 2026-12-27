# HTTPS and certificates

An address speaks TLS when `listeners` says so. Then it also has HTTP/2, and HTTP/3 on the same port number with UDP.

## Certificates that come by themselves

```toml
[acme]
folder = "/var/lib/limentin/certificates"
terms_agreed = true
contact = "mailto:you@example.com"

[[certificates]]
name = "shop"
hosts = ["shop.example.com", "www.shop.example.com"]

[[listeners]]
address = "0.0.0.0:443"
tls = { certificates = ["shop"] }

[[virtual_servers]]
name = "shop"
listen = ["0.0.0.0:443", "0.0.0.0:80"]
hosts = ["shop.example.com", "www.shop.example.com"]
rules = [{ when = "scheme == 'http'", redirect = { to = "https://${host}${sent_target}", status = 308 } }]
routes = [{ path = "/", pool = "app" }]
```

They come from Let's Encrypt, or from any other authority that speaks ACME (`directory`). It asks at port 80 whether the name is yours, and the gateway answers that by itself. A certificate is renewed when a third of its time is left.

For names with a star, and for computers that the internet can't reach, the proof goes over DNS: `dns_command` is a program of yours that adds and removes a record.

## Certificates from files

```toml
[[certificates]]
name = "shop"
certificate = "/etc/limentin/authority/example.pem"
key = "/etc/limentin/authority/example.key"

[[listeners]]
address = "0.0.0.0:443"
tls = { certificates = ["shop"], min_version = "1.3" }
```

The user `limentin` has to be able to read both files. For those of `certbot`, [two commands](from-nginx.md#2-run-it-next-to-nginx) see to that. A new file is noticed within seconds. If it doesn't fit its key, the old one stays, and the log says so. With several certificates, the name that the client asks for decides which one it gets.

## Certificates of your own

For services that only talk to each other, and for tests:

```bash
sudo -u limentin limentin authority create /etc/limentin/authority --classic
sudo -u limentin limentin authority sign /etc/limentin/authority orders orders.internal
```

Whoever trusts `authority.pem` trusts every certificate that it signs. Without `--classic`, they are signed in a way that a quantum computer can't fake, which only recent programs understand.

## Clients that need a certificate

```toml
[[listeners]]
address = "0.0.0.0:443"

[listeners.tls]
certificates = ["site"]
client_certificates = { authorities = "/etc/limentin/authority/authority.pem" }
```

Rules know the name in it as `tls.client_name`, and the server gets the certificate in the header `Client-Cert`.

## Recorded today, read tomorrow

Somebody could record encrypted traffic now, and read it when there is a quantum computer. So keys are agreed on in a way that is safe from that, with every client that knows how. `limentin status` counts them. `post_quantum = "required"` refuses the others.

## Only HTTPS from now on

`{ security_headers = {} }` as a rule tells browsers to come back over HTTPS only, for a year, and adds the other headers that every page should have. Be sure that HTTPS works on all your names before you turn it on.
