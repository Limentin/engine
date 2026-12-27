#!/bin/sh
# Debian says `configure` and the version from before, RPM how many versions are there now.
set -e
is_new=false
if [ "$1" = configure ] && [ -z "$2" ] || [ "$1" = 1 ]; then
  is_new=true
fi
if [ ! -d /run/systemd/system ]; then
  exit 0
fi

systemctl daemon-reload
if $is_new; then
  # Whether a new service starts by itself is a rule of each distribution.
  systemctl preset limentin.service > /dev/null 2>&1 || true
  if systemctl is-enabled --quiet limentin.service; then
    systemctl start limentin.service || true
  fi
  echo "Limentin is installed. \`limentin new\` lists configs to begin with, and"
  echo "\`sudo limentin console\` opens the console. The config is /etc/limentin/limentin.toml."
elif systemctl is-active --quiet limentin.service; then
  # The new program takes over the open connections. If it can't, a restart cuts them.
  limentin upgrade /run/limentin/admin.sock || systemctl restart limentin.service
fi
