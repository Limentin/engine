#!/bin/sh
# Builds `tests/plugin.wasm`. It needs `rustup target add wasm32-wasip2`.
set -e
cd "$(dirname "$0")"
cargo build --release --target wasm32-wasip2 --target-dir ../../../../target/plugin-for-tests
cp ../../../../target/plugin-for-tests/wasm32-wasip2/release/plugin_for_tests.wasm ../plugin.wasm
