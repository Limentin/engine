#!/usr/bin/env bash
# Installs the packages of `target/packages/out` on clean systems with systemd, uses the gateway,
# replaces it while requests come in, and removes it again. Needs Docker.
#
#   packaging/try.sh [deb|rpm]
set -euo pipefail
cd "$(dirname "$0")/.."
kinds=("$@")
[ $# -gt 0 ] || kinds=(deb rpm)

for kind in "${kinds[@]}"; do
  package=$(ls -t target/packages/out/*."$kind" | head -1)
  echo "== $package"
  image=limentin-try-$kind
  # A proxy that is set here counts for the container too.
  docker build --quiet --network host --tag "$image" \
    --build-arg http_proxy --build-arg https_proxy - < "packaging/linux/try-$kind.Dockerfile"
  container=$(docker run --detach --privileged --cgroupns private --tmpfs /run --tmpfs /tmp \
    --volume "$(realpath "$package"):/limentin.$kind:ro" \
    --volume "$PWD/packaging/linux/try-inside.sh:/try.sh:ro" \
    "$image")
  trap 'docker rm --force "$container" > /dev/null' EXIT
  docker exec "$container" bash /try.sh "$kind"
  docker rm --force "$container" > /dev/null
  trap - EXIT
done
echo "all packages work"
