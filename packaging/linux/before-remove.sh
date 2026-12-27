#!/bin/sh
# Not when a newer version replaces this one.
set -e
if [ "$1" = remove ] || [ "$1" = 0 ]; then
  if [ -d /run/systemd/system ]; then
    systemctl disable --now limentin.service || true
  fi
fi
