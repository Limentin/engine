#!/usr/bin/env bash
# Goes through the first chapters of the guide on a clean Ubuntu, with the package that
# `packaging/package.sh` has made. Needs Docker.
#
#   guide/test/walk.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
docker build --quiet --network host --tag limentin-guide \
  --build-arg http_proxy --build-arg https_proxy - < guide/test/Dockerfile > /dev/null
container=$(docker run --detach --privileged --cgroupns private --tmpfs /run --tmpfs /tmp \
  --volume "$PWD/guide:/guide:ro" limentin-guide)
trap 'docker rm --force "$container" > /dev/null' EXIT
package=$(ls -t target/packages/out/*.deb | head -1)
docker cp --quiet "$package" "$container:/home/sam/"
until docker exec "$container" test -S /run/systemd/private; do sleep 0.2; done
docker exec --user sam --workdir /home/sam "$container" \
  python3 /guide/test/walk.py /guide/install.md /guide/first-site.md /guide/find-a-fault.md
