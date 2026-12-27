#!/bin/sh
# What must pass before a push. CI runs the same script.
set -e
cd "$(dirname "$0")"
# The manifest needs Python 3.11 or newer, and the one that comes with a Mac is older.
for PYTHON in python3 python3.14 python3.13 python3.12 python3.11 ""; do
  [ -n "$PYTHON" ] || { echo "Python 3.11 or newer is needed"; exit 1; }
  "$PYTHON" -c "import tomllib" 2>/dev/null && break
done
"$PYTHON" scripts/check_crates.py
"$PYTHON" -m unittest discover -s scripts/tests
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --locked
"$PYTHON" comparison/compare.py --program target/debug/limentin
LIMENTIN=target/debug/limentin "$PYTHON" guide/options.py --check
LIMENTIN=target/debug/limentin "$PYTHON" guide/test/pages.py
