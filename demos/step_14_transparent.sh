#!/bin/bash
# Step 14, for Linux: clients that know nothing of the proxy. Three networks of their own on this
# computer, for a client, the gateway and a server. Nothing outside of them changes.
#
# Usage: sudo demos/step_14_transparent.sh [program]
# Needs ip, iptables, nginx, curl, nc and openssl.
set -uf
PROGRAM=$(realpath "${1:-$(dirname "$0")/../target/release/limentin}")
FOLDER=$(mktemp -d)
CLIENT=limentin-c GATEWAY=limentin-g SERVER=limentin-s
GOOD=0

clean() {
  [ -f "$FOLDER/nginx.pid" ] && kill "$(cat "$FOLDER/nginx.pid")"
  for one in $CLIENT $GATEWAY $SERVER; do ip netns del $one 2>/dev/null; done
  rm -r "$FOLDER"
  # Only ours: it names the sites for the network of the gateway.
  rm -r "/etc/netns/$GATEWAY" 2>/dev/null
}
trap clean EXIT

say() {
  if [ "$2" = "$3" ]; then echo "ok    $1: $2"; else echo "WRONG $1: $2, not $3"; GOOD=1; fi
}

for one in $CLIENT $GATEWAY $SERVER; do ip netns add $one && ip -n $one link set lo up || exit 1; done
ip link add eth0 netns $CLIENT type veth peer name inside netns $GATEWAY
ip link add eth0 netns $SERVER type veth peer name outside netns $GATEWAY
ip -n $CLIENT addr add 10.9.0.2/24 dev eth0
ip -n $GATEWAY addr add 10.9.0.1/24 dev inside
ip -n $GATEWAY addr add 10.8.0.1/24 dev outside
ip -n $SERVER addr add 10.8.0.2/24 dev eth0
ip -n $CLIENT link set eth0 up
ip -n $GATEWAY link set inside up
ip -n $GATEWAY link set outside up
ip -n $SERVER link set eth0 up
ip -n $CLIENT route add default via 10.9.0.1
ip -n $SERVER route add default via 10.8.0.1
mkdir -p "/etc/netns/$GATEWAY"
echo "10.8.0.2 site.test other.test" > "/etc/netns/$GATEWAY/hosts"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=site.test \
  -keyout "$FOLDER/key" -out "$FOLDER/chain" 2>/dev/null
cat > "$FOLDER/nginx.conf" <<END
events {}
pid $FOLDER/nginx.pid;
error_log $FOLDER/nginx.log;
http {
  access_log off;
  server {
    listen 80;
    listen 443 ssl;
    ssl_certificate $FOLDER/chain;
    ssl_certificate_key $FOLDER/key;
    return 200 "welcome";
  }
}
END
ip netns exec $SERVER nginx -c "$FOLDER/nginx.conf"

get() {
  ip netns exec $CLIENT env -u http_proxy -u https_proxy -u all_proxy \
    curl -q -k -s -m 5 --noproxy '*' -o /dev/null -w '%{http_code}' "$@"
}

for mode in redirect tproxy; do
  echo; echo "transparent = \"$mode\""
  if [ $mode = redirect ]; then
    ip netns exec $GATEWAY iptables -t nat -A PREROUTING -i inside -p tcp -j REDIRECT --to-ports 18480
  else
    ip netns exec $GATEWAY iptables -t nat -F
    ip netns exec $GATEWAY iptables -t mangle -A PREROUTING -i inside -p tcp \
      -j TPROXY --on-port 18480 --tproxy-mark 1
    ip -n $GATEWAY rule add fwmark 1 lookup 100
    ip -n $GATEWAY route add local 0.0.0.0/0 dev lo table 100
  fi
  cat > "$FOLDER/limentin.toml" <<END
[[forward_proxies]]
name = "out"
listen = "0.0.0.0:18480"
transparent = "$mode"
clients = ["10.9.0.0/24"]
[[forward_proxies.allow]]
to = "site.test"
private = ["10.8.0.0/24"]
[[forward_proxies.allow]]
to = "10.8.0.2"
ports = [8022]
private = ["10.8.0.0/24"]
END
  ip netns exec $GATEWAY "$PROGRAM" run "$FOLDER/limentin.toml" 2> "$FOLDER/log" &
  RUNNING=$!
  ip netns exec $SERVER sh -c "(echo I speak first; sleep 3) | timeout 6 nc -l -p 8022 -q 1" >/dev/null &
  sleep 1
  say "a listed site" "$(get --resolve site.test:80:10.8.0.2 http://site.test/)" 200
  # The client says one name and goes to another address. The name counts, and the gateway looks it
  # up itself.
  say "with TLS, and a wrong address" "$(get --resolve site.test:443:203.0.113.9 https://site.test/)" 200
  say "another site" "$(get --resolve other.test:80:10.8.0.2 http://other.test/)" 000
  say "another site with TLS" "$(get --resolve other.test:443:10.8.0.2 https://other.test/)" 000
  say "a listed address, where the server speaks first" \
    "$(ip netns exec $CLIENT timeout 3 nc 10.8.0.2 8022 </dev/null | head -1)" "I speak first"
  say "straight to the gateway" "$(get http://10.9.0.1:18480/)" 000
  kill -TERM $RUNNING; wait $RUNNING
done
exit $GOOD
