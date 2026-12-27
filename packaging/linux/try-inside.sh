#!/usr/bin/env bash
# What `packaging/try.sh` does inside of a clean system.
set -euo pipefail
kind=$1
config=/etc/limentin/limentin.toml

fail() {
  echo "FAILED: $1"
  journalctl --unit limentin --no-pager --lines 30 || true
  exit 1
}

# Tries it for ten seconds.
soon() {
  for _ in $(seq 100); do
    if "$@" > /dev/null 2>&1; then
      return
    fi
    sleep 0.1
  done
  fail "$*"
}

install_it() {
  case $kind in
    deb) dpkg --install /limentin.deb ;;
    rpm) rpm --upgrade --replacepkgs /limentin.rpm ;;
  esac
}

main_process() {
  systemctl show limentin --property MainPID --value
}

soon test -S /run/systemd/private
install_it
if [ "$kind" = rpm ]; then
  # There, no service starts by itself.
  systemctl enable --now limentin
fi
soon systemctl is-active limentin
limentin status > /dev/null || fail "status"
[ "$(stat -c %U "/proc/$(main_process)")" = limentin ] || fail "it doesn't run as its own user"
echo "installed and running, exposure: $(systemd-analyze security limentin | tail -1)"

# The config of the package makes room for a real one.
limentin new first "$config" to=127.0.0.1:1 > /dev/null || fail "new"
[ "$(stat -c '%U %a' "$config")" = "limentin 640" ] || fail "the config belongs to somebody else"
cat > "$config" <<'TOML'
[admin]
socket = "/run/limentin/admin.sock"

[[access_logs]]
file = "/var/log/limentin/access.log"

[[virtual_servers]]
name = "site"
listen = "0.0.0.0:80"
routes = [{ path = "/", rules = [{ answer = { text = "hello" } }] }]
TOML
limentin check "$config" > /dev/null || fail "check"
systemctl reload limentin || fail "reload"
[ "$(curl -sS http://127.0.0.1/)" = hello ] || fail "no answer on port 80"
soon grep -q '"status":200' /var/log/limentin/access.log
limentin save > /dev/null || fail "it can't write its own config"
echo "answers on port 80, and writes its log and its config"

if command -v logrotate > /dev/null; then
  logrotate --force /etc/logrotate.d/limentin || fail "logrotate"
  [ -s /var/log/limentin/access.log.1 ] || fail "the log is still in its place"
  curl -sS http://127.0.0.1/ > /dev/null
  soon grep -q '"status":200' /var/log/limentin/access.log
  echo "begins a new log when the old one is moved away"
fi

(limentin console --port 18480 > /tmp/console 2>&1 & echo $! > /tmp/console.pid)
soon curl -fsS http://127.0.0.1:18480/
curl -sS http://127.0.0.1:18480/ | grep -q '<title>Limentin' || fail "no console"
kill "$(cat /tmp/console.pid)"
echo "has the console"

# The same package once more is what a new version does.
before=$(main_process)
(for _ in $(seq 400); do curl -sS --max-time 5 http://127.0.0.1/ || echo " broken"; echo; done > /tmp/during) &
requests=$!
install_it > /dev/null
wait $requests
[ "$(sort /tmp/during | uniq -c | wc -l)" = 1 ] || fail "$(grep -c broken /tmp/during) requests broke"
[ "$(main_process)" != "$before" ] || fail "the old program still runs"
soon systemctl is-active limentin
systemctl restart limentin
soon curl -fsS http://127.0.0.1/
echo "a new version takes over, and none of 400 requests broke"

case $kind in
  deb) dpkg --remove limentin > /dev/null ;;
  rpm) rpm --erase limentin ;;
esac
systemctl is-active limentin > /dev/null && fail "it still runs"
ls "$config"* > /dev/null || fail "the config is gone"
if [ "$kind" = deb ]; then
  dpkg --purge limentin > /dev/null
  [ ! -e /var/lib/limentin ] && [ ! -e "$config" ] || fail "something is left"
fi
echo "can be removed"
