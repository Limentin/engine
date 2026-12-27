#!/usr/bin/env bash
# Puts the program, the console and what belongs to them into packages, for the system it runs on.
#
#   packaging/package.sh <version> <program> <folder with the built console>
#
# Everything ends up in `target/packages/out`: a `.tar.gz`, and on Linux a `.deb` and a `.rpm`, for
# which it needs nfpm (https://nfpm.goreleaser.com). NFPM says where that is.
set -euo pipefail
[ $# = 3 ] || { sed -n '4p' "$0"; exit 2; }
version=$1
program=$(realpath "$2")
console=$(realpath "$3")
cd "$(dirname "$0")/.."

system=$(uname -s | sed 's/Darwin/macos/; s/Linux/linux/')
processor=$(uname -m | sed 's/aarch64/arm64/; s/x86_64/amd64/')
name=limentin-$version-$system-$processor
out=$PWD/target/packages/out
stage=$PWD/target/packages/$name
rm -rf "$stage"
mkdir -p "$out" "$stage"/{bin,share/limentin,share/doc/limentin}
stage_share=$stage/share

[ -f "$console/index.html" ] || { echo "$console isn't a built console"; exit 1; }
install -m 755 "$program" "$stage/bin/limentin"
cp -R "$console" "$stage_share/limentin/console"
"$program" schema > "$stage_share/limentin/schema.json"
cp packaging/limentin.toml "$stage_share/limentin/limentin.toml"
packaging/licenses.py > "$stage_share/doc/limentin/third-party-licenses.txt"
for file in LICENSE NOTICE; do
  if [ -f "$file" ]; then
    cp "$file" "$stage_share/doc/limentin/"
  fi
done
"$program" check packaging/limentin.toml > /dev/null

# The same files give the same archive, byte by byte.
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH
python3 packaging/archive.py "$stage" "$out/$name.tar.gz" "$SOURCE_DATE_EPOCH"

if [ "$system" = linux ]; then
  export VERSION=$version PROCESSOR=$processor STAGE=$stage
  for kind in deb rpm; do
    "${NFPM:-nfpm}" package --config packaging/linux/nfpm.yaml --packager "$kind" --target "$out"
  done
fi
ls -l "$out"
