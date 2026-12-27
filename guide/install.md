# Install it

Take the file for your system from the [releases](https://github.com/Limentin/engine/releases).

## Debian and Ubuntu

For Debian 11, Ubuntu 20.04 and newer.

```console
$ sudo apt-get install ./limentin_*_amd64.deb
```

The gateway runs as a service now, but it listens nowhere yet. It is only there for the commands on this computer:

```console
$ sudo limentin status
config 1
…
```

## Red Hat, Fedora, Alma, Rocky and Amazon Linux

For version 9 of Red Hat and its relatives, Amazon Linux 2023, and newer.

```bash
sudo dnf install ./limentin-*.x86_64.rpm
sudo systemctl enable --now limentin
sudo limentin status
```

## macOS

```bash
brew install limentin/tap/limentin
brew services start limentin
limentin status
```

The config is `/opt/homebrew/etc/limentin/limentin.toml` there, or `/usr/local/etc/limentin/limentin.toml` with an Intel processor.

## Container

```bash
docker run --name gateway --publish 80:80 --publish 443:443 --publish 443:443/udp \
  --volume "$PWD/limentin.toml:/etc/limentin/limentin.toml:ro" \
  --volume limentin:/var/lib/limentin \
  ghcr.io/limentin/limentin
docker exec gateway limentin status
```

There is no shell in the image, it runs without root rights, and it also works with `--read-only --tmpfs /run/limentin:uid=65532 --cap-drop ALL`. In a cluster, [Kubernetes](kubernetes.md) has a better way.

## Any other Linux

The archive has the program in `bin/`, the console in `share/`, and nothing that has to be installed. It needs glibc 2.31 or newer.

```bash
tar -xzf limentin-*-linux-amd64.tar.gz
./limentin-*/bin/limentin --version
```

## Is it really ours?

Every file is signed, with the commit and the workflow that made it. With the command line of GitHub:

```bash
gh attestation verify limentin_*_amd64.deb --repo Limentin/engine
```

## Where things are

| | |
|---|---|
| `/etc/limentin/limentin.toml` | The config. The folder belongs to the user `limentin`, as which the gateway runs |
| `/var/lib/limentin` | What has to be there after a restart, such as certificates |
| `/var/cache/limentin` | The cache on disk, if there is one |
| `/var/log/limentin` | Logs, if the config writes some |
| `/run/limentin/admin.sock` | Where the commands reach the gateway |
| `journalctl -u limentin` | What the gateway itself has to say |

Next: [put a site behind it](first-site.md).
