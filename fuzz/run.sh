#!/bin/sh
# Looks for inputs that break what reads the bytes of strangers. All it writes is in `target/fuzz`:
# what it finds in `found/<target>`, what it learned in `learned/<target>`.
#
#   fuzz/run.sh <target> [seconds]     one target, for a minute
#   fuzz/run.sh all [seconds]          each of them
#   fuzz/run.sh <target> <file>        a file that was found, once more
#
# It needs clang or gcc for libFuzzer, and no other Rust than the usual one.
set -e
cd "$(dirname "$0")"
PASSES="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4"
PASSES="$PASSES -Cllvm-args=-sanitizer-coverage-inline-8bit-counters"
PASSES="$PASSES -Cllvm-args=-sanitizer-coverage-pc-table -Cllvm-args=-sanitizer-coverage-trace-compares"
SYSTEM=$(rustc -vV | sed -n 's/^host: //p')
RUSTFLAGS="$PASSES --cfg fuzzing -Ccodegen-units=1" \
  cargo build --release --quiet --target "$SYSTEM" --target-dir ../target/fuzz
PROGRAM=../target/fuzz/$SYSTEM/release/limentin-fuzz

[ -n "$1" ] || { sed -n '5,7s/^#   //p' "$0"; exit 2; }
if [ -f "$2" ]; then
  LIMENTIN_FUZZ=$1 exec "$PROGRAM" "$2"
fi
PLACE=../target/fuzz
./seeds.py "$PLACE"
TARGETS=$1
[ "$1" = all ] && TARGETS=$(sed -n 's/^  ("\([a-z-]*\)", .*/\1/p' src/targets.rs)
for TARGET in $TARGETS; do
  mkdir -p "$PLACE/learned/$TARGET" "$PLACE/found/$TARGET"
  WORDS=
  [ -f "$PLACE/words/$TARGET" ] && WORDS="-dict=$PLACE/words/$TARGET"
  # shellcheck disable=SC2086 # no words at all when there is no list
  LIMENTIN_FUZZ=$TARGET "$PROGRAM" "$PLACE/learned/$TARGET" "$PLACE/seeds/$TARGET" $WORDS \
    -max_total_time="${2:-60}" -max_len=8192 -timeout=10 -rss_limit_mb=2048 \
    -artifact_prefix="$PLACE/found/$TARGET/" 2> "$PLACE/found/$TARGET.log" || {
    tail -30 "$PLACE/found/$TARGET.log"
    echo "$TARGET: found something"
    exit 1
  }
  echo "$TARGET: $(grep '^Done' "$PLACE/found/$TARGET.log")"
done
