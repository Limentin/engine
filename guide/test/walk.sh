#!/usr/bin/env bash
# Goes through chapters of the guide on clean computers with Ubuntu, with the package that
# `packaging/package.sh` has made. Needs Docker.
#
#   guide/test/walk.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
docker build --quiet --network host --tag limentin-guide \
  --build-arg http_proxy --build-arg https_proxy - < guide/test/Dockerfile > /dev/null
package=$(ls -t target/packages/out/*.deb | head -1)
containers=()
trap 'docker rm --force "${containers[@]}" > /dev/null' EXIT

# One computer, on which somebody reads these pages one after the other.
walk() {
  docker cp --quiet "$package" "$1:/home/sam/"
  until docker exec "$1" test -S /run/systemd/private; do sleep 0.2; done
  docker exec --user sam --workdir /home/sam "$1" python3 /guide/test/walk.py "${@:2}"
}

for _ in 1 2 3; do
  containers+=("$(docker run --detach --privileged --cgroupns private --tmpfs /run --tmpfs /tmp \
    --volume "$PWD/guide:/guide:ro" limentin-guide)")
done
walk "${containers[0]}" /guide/{install,first-site,find-a-fault,console-and-api}.md &
walks=($!)
walk "${containers[1]}" /guide/{install,from-nginx}.md &
walks+=($!)
walk "${containers[2]}" /guide/{install,files-and-cache}.md &
walks+=($!)
for one in "${walks[@]}"; do wait "$one"; done
