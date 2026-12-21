#!/bin/sh
# Rebuild + pack make-ca-1.16.1 (BLFS 13.1). Idempotent: safe to rerun.
# Produces $OUT/make-ca-1.16.1-1.<arch>.chun for distribution.
#
# Usage:  scripts/rebuild/make-ca.sh
# Paths are overridable: SRC STAGE_ROOT OUT YUER
set -e

NAME=make-ca-1.16.1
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

# BLFS patch: drop the deprecated mktemp -t option.
sed '/mktemp/s/-t //' -i make-ca

make DESTDIR="$STAGE" install

# /etc/ssl/local belongs to the package (BLFS requires this directory; the
# make-ca script stores user trust overrides there).
mkdir -p "$STAGE/etc/ssl/local"

# shell script package: no ELF, fold in the list's declared deps.
cd "$YUER"
PARAMS=$(python3 ./scripts/pack-deps.py "$STAGE" --list-deps)
echo "params: $PARAMS"
./scripts/yuer pack "$STAGE" $PARAMS --out "$OUT"
ls -la "$OUT/$NAME"-1.*.chun
