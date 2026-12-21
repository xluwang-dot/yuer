#!/bin/sh
# Rebuild + pack iptables-1.8.13 (BLFS 13.1). Idempotent: safe to rerun.
# Produces $OUT/iptables-1.8.13-1.<arch>.chun for distribution.
#
# Usage:  scripts/rebuild/iptables.sh
# Paths are overridable: SRC STAGE_ROOT OUT YUER
set -e

NAME=iptables-1.8.13
SRC=${SRC:-/sources}
STAGE_ROOT=${STAGE_ROOT:-/root/flow/stage}
OUT=${OUT:-/root/flow/out}
YUER=${YUER:-/root/yuer}
STAGE="$STAGE_ROOT/$NAME"

rm -rf "$STAGE"
mkdir -p "$STAGE" "$OUT"

cd "$SRC"
rm -rf "$NAME"
tar xJf "$NAME.tar.xz"
cd "$NAME"

./configure --prefix=/usr --sysconfdir=/etc --with-xtlibdir=/lib/xtables
make
make DESTDIR="$STAGE" install

cd "$YUER"
PARAMS=$(python3 ./scripts/pack-deps.py "$STAGE")
echo "params: $PARAMS"
./scripts/yuer pack "$STAGE" $PARAMS --out "$OUT"
ls -la "$OUT/$NAME"-1.*.chun
