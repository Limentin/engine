# Several gateways

One gateway is one thing that can fail. Two of them can share their config and what they know, so that nobody notices when one is gone.

## Make a secret

The same file on both computers. Whoever has it belongs to them.

```bash
openssl rand -hex 32 | sudo tee /etc/limentin/cluster-secret > /dev/null
sudo chown limentin /etc/limentin/cluster-secret && sudo chmod 600 /etc/limentin/cluster-secret
```

## The same config on both

```toml
[cluster]
secret_file = "/etc/limentin/secret"
members = [
  { name = "left", address = "192.0.2.1:7946" },
  { name = "right", address = "192.0.2.2:7946" },
]
```

A gateway takes the name of its computer. If that is another one, `systemctl edit limentin` can add `--name left` to the command.

The port 7946 has to be open between them, for TCP and UDP. Then:

- **A change at one is a change at both.** If one refuses it, nobody uses it.
- **Limits, quotas, counters, sessions and sticky clients** count for both.
- **`limentin status`** shows which others are there.

## An address that moves

Clients need one address that leads to whichever gateway is alive. In one network, the gateways can do that themselves:

```toml
[cluster]
secret_file = "/etc/limentin/secret"
members = [
  { name = "left", address = "192.0.2.1:7946" },
  { name = "right", address = "192.0.2.2:7946" },
]
addresses = [{ address = "192.0.2.10/24", interface = "eth0" }]
```

When the one that has `192.0.2.10` is gone, the other one has it after about three seconds. This needs more rights than the service has by itself:

```bash
sudo systemctl edit limentin
```

```ini
[Service]
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
RestrictAddressFamilies=AF_PACKET
```

In a cloud, addresses usually don't move like that. Use its load balancer, or [DNS that knows which place works](tcp-udp-dns.md#several-places-for-one-name).

## Try it

Stop one of them while you load a page again and again: `sudo systemctl stop limentin`. It is better to find out now than when it happens by itself.
