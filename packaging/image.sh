#!/usr/bin/env bash
# Makes the container image out of the archives for Linux.
#
#   packaging/image.sh [--push] <version> <name of the image> <folder with the archives>
#
# With `--push`, it is one image for all processors and goes to the registry. GitHub gets its digest.
# Without, it is only for this computer.
set -euo pipefail
push=false
if [ "${1:-}" = --push ]; then
  push=true
  shift
fi
[ $# = 3 ] || { sed -n '4p' "$0"; exit 2; }
version=$1
name=$2
archives=$(realpath "$3")
cd "$(dirname "$0")/.."

context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
mkdir "$context/empty"
platforms=()
for processor in amd64 arm64; do
  archive=$archives/limentin-$version-linux-$processor.tar.gz
  if [ -f "$archive" ]; then
    mkdir "$context/$processor"
    tar -xzf "$archive" -C "$context/$processor" --strip-components=1
    platforms+=("linux/$processor")
  fi
done

options=(
  --file packaging/linux/Dockerfile
  --label "org.opencontainers.image.title=Limentin"
  --label "org.opencontainers.image.version=$version"
  --label "org.opencontainers.image.source=https://github.com/Limentin/engine"
)
if ! $push; then
  docker build "${options[@]}" --tag "$name" "$context"
  exit
fi
[ ${#platforms[@]} = 2 ] || { echo "an archive is missing in $archives"; exit 1; }
# Only this kind of builder can make an image for several processors.
docker buildx create --name limentin --driver docker-container --use > /dev/null
trap 'docker buildx rm limentin > /dev/null; rm -rf "$context"' EXIT
docker buildx build "${options[@]}" --push --metadata-file "$context/made.json" \
  --platform "$(IFS=,; echo "${platforms[*]}")" \
  --tag "$name:$version" --tag "$name:latest" "$context"
digest=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' \
  "$context/made.json")
echo "digest=$digest" >> "${GITHUB_OUTPUT:-/dev/stdout}"
