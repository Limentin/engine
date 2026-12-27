#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
# Only `apt purge` asks for this. It also removes the certificates that the gateway got by itself.
if [ "$1" = purge ]; then
  rm -rf /var/lib/limentin /var/cache/limentin /var/log/limentin
fi
