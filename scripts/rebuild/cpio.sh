#!/bin/sh
# Rebuild + pack cpio-2.15 (BLFS 13.1). Idempotent: safe to rerun.
# Produces $OUT/cpio-2.15-1.<arch>.chun for distribution.
#
# Usage:  scripts/rebuild/cpio.sh
# Paths are overridable: SRC STAGE_ROOT OUT YUER
set -e

NAME=cpio-2.15
SRC=${SRC:-/sources}
STAGE_ROOT=${STAGE_ROOT:-/root/flow/stage}
OUT=${OUT:-/root/flow/out}
YUER=${YUER:-/root/yuer}
STAGE="$STAGE_ROOT/$NAME"

rm -rf "$STAGE"
mkdir -p "$STAGE" "$OUT"

cd "$SRC"
rm -rf "$NAME"
tar xjf "$NAME.tar.bz2"
cd "$NAME"

./configure --prefix=/usr --disable-static
make
make DESTDIR="$STAGE" install

cd "$YUER"
PARAMS=$(python3 ./scripts/pack-deps.py "$STAGE")
echo "params: $PARAMS"
./scripts/yuer pack "$STAGE" $PARAMS --out "$OUT"
ls -la "$OUT/$NAME"-1.*.chun
