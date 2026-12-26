#!/bin/sh
# Step 1: one address in front of an API and a UI, as in examples/api-and-ui.toml.
set -e
cd "$(dirname "$0")/.."
cargo build --release --quiet
DIR=$(mktemp -d)
trap 'kill $PIDS 2>/dev/null; rm -rf "$DIR"' EXIT
cat > "$DIR/backend.py" <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        text = f"{sys.argv[1]} got {self.path} from {self.headers['x-forwarded-for']}\n".encode()
        self.send_response(200)
        self.send_header("content-length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)

    def log_message(self, *_):
        pass

ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Backend).serve_forever()
PY
python3 "$DIR/backend.py" API 9001 & PIDS=$!
python3 "$DIR/backend.py" UI 9002 & PIDS="$PIDS $!"
./target/release/limentin run examples/api-and-ui.toml & PIDS="$PIDS $!"
sleep 1
for path in "/" "/shop?page=2" "/api-svc/users?id=7" "/api-svc/..%2fadmin"; do
  printf '%-24s -> ' "$path"
  curl -s --path-as-is "http://127.0.0.1:8080$path"
done
