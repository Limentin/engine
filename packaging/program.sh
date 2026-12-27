#!/usr/bin/env bash
# Builds the program for a release into `target/packages/<system>-<processor>/limentin`.
#
# On Linux, this happens in a container with Debian 11, so that the program runs wherever there is
# glibc 2.31 or newer: Debian 11, Ubuntu 20.04, RHEL 9, Amazon Linux 2023. Needs Docker and rustup.
set -euo pipefail
cd "$(dirname "$0")/.."

system=$(uname -s | tr '[:upper:]' '[:lower:]')
processor=$(uname -m | sed 's/aarch64/arm64/; s/x86_64/amd64/')
out=target/packages/$system-$processor
mkdir -p "$out"

build=(cargo build --release --locked -p limentin --target-dir target/portable)
if [ "$system" = linux ]; then
  rustup show active-toolchain > /dev/null || rustup toolchain install
  cargo fetch --locked
  docker run --rm --network none \
    --user "$(id -u):$(id -g)" \
    --volume "$PWD:$PWD" --workdir "$PWD" \
    --volume "${CARGO_HOME:-$HOME/.cargo}:/cargo" --env CARGO_HOME=/cargo \
    --volume "${RUSTUP_HOME:-$HOME/.rustup}:/rustup" --env RUSTUP_HOME=/rustup \
    --env CARGO_INCREMENTAL=0 --env HOME=/tmp \
    buildpack-deps:bullseye \
    bash -c 'PATH=/cargo/bin:$PATH; exec "$@"' build "${build[@]}"
else
  "${build[@]}"
fi
cp target/portable/release/limentin "$out/limentin"
echo "$out/limentin"
