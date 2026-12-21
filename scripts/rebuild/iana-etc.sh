#!/bin/sh
# Rebuild + pack iana-etc-20261130 (data-only package, no configure).
# Idempotent: safe to rerun. On a machine where the files already exist the
# install step is pure noop — that is how a "wild" install gets adopted.
# Produces $OUT/iana-etc-20261130-1.<arch>.chun for distribution.
#
# Usage:  scripts/rebuild/iana-etc.sh
# Paths are overridable: SRC STAGE_ROOT OUT YUER
set -e

NAME=iana-etc-20261130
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

# No build system: generate + install straight into the staging root.
make
make DESTDIR="$STAGE" install

# No ELF in this package; the core list declares no deps for it either.
cd "$YUER"
PARAMS=$(python3 ./scripts/pack-deps.py "$STAGE")
echo "params: $PARAMS (rc=3 expected: no ELF)"
./scripts/yuer pack "$STAGE" $PARAMS --out "$OUT"
ls -la "$OUT/$NAME"-1.*.chun
