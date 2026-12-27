#!/bin/sh
# The user that the gateway runs as. Files of the package belong to it, so it has to come first.
set -e
if ! getent passwd limentin > /dev/null; then
  useradd --system --user-group --home-dir /var/lib/limentin --no-create-home \
    --shell /usr/sbin/nologin --comment "Limentin gateway" limentin
fi
