#!/bin/sh
# Rebuild + pack libtasn1-4.21.0 (BLFS 13.1). Idempotent: safe to rerun.
# Produces $OUT/libtasn1-4.21.0-1.<arch>.chun for distribution.
#
# Usage:  scripts/rebuild/libtasn1.sh
# Paths are overridable: SRC STAGE_ROOT OUT YUER
set -e

NAME=libtasn1-4.21.0
SRC=${SRC:-/sources}
STAGE_ROOT=${STAGE_ROOT:-/root/flow/stage}
OUT=${OUT:-/root/flow/out}
YUER=${YUER:-/root/yuer}
STAGE="$STAGE_ROOT/$NAME"

rm -rf "$STAGE"
mkdir -p "$STAGE" "$OUT"

cd "$SRC"
rm -rf "$NAME"
tar xzf "$NAME.tar.gz"
cd "$NAME"

./configure --prefix=/usr --disable-static
make
make DESTDIR="$STAGE" install

cd "$YUER"
PARAMS=$(python3 ./scripts/pack-deps.py "$STAGE")
echo "params: $PARAMS"
./scripts/yuer pack "$STAGE" $PARAMS --out "$OUT"
ls -la "$OUT/$NAME"-1.*.chun
