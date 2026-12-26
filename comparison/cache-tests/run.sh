#!/bin/sh
# The public tests for HTTP caches: https://github.com/http-tests/cache-tests
# Usage: comparison/cache-tests/run.sh <folder of cache-tests, after `npm install` in it> [part of a test's name]
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
TESTS=$(cd "$1" && pwd)
export no_proxy='*' NO_PROXY='*'
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy
PLACE=$(mktemp -d)
(cd "$TESTS" && npm_config_port=18474 npm_config_protocol=http npm_config_pidfile="$PLACE/pid" \
  exec node test-engine/server/server.mjs) > "$PLACE/server.log" 2>&1 &
SERVER=$!
"${LIMENTIN:-$HERE/../../target/release/limentin}" run "$HERE/limentin.toml" 2> "$PLACE/limentin.log" &
GATEWAY=$!
trap 'kill $SERVER $GATEWAY; rm -r "$PLACE"' EXIT
sleep 1
node "$HERE/client.mjs" "$TESTS" http://127.0.0.1:18473 $2
