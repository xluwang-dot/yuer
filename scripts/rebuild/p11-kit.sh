#!/bin/sh
# Rebuild + pack p11-kit-0.26.5 (BLFS 13.1). Idempotent: safe to rerun.
# Produces $OUT/p11-kit-0.26.5-1.<arch>.chun for distribution.
#
# Two BLFS-required steps are baked in:
#   1. the anchor hook edit in trust/trust-extract-compat;
#   2. the update-ca-certificates symlink, staged with a RELATIVE target so it
#      still resolves after landing in /usr/bin on the target machine.
#
# Usage:  scripts/rebuild/p11-kit.sh
# Paths are overridable: SRC STAGE_ROOT OUT YUER
set -e

NAME=p11-kit-0.26.5
SRC=${SRC:-/sources}
STAGE_ROOT=${STAGE_ROOT:-/root/flow/stage}
OUT=${OUT:-/root/flow/out}
YUER=${YUER:-/root/yuer}
STAGE="$STAGE_ROOT/$NAME"

rm -rf "$STAGE"
mkdir -p "$STAGE" "$OUT"

cd "$SRC"
rm -rf "$NAME" p11-build
tar xJf "$NAME.tar.xz"
cd "$NAME"

# BLFS: distribution-specific anchor hook.
sed '20,$ d' -i trust/trust-extract-compat
cat >> trust/trust-extract-compat << 'EOF'
# Copy existing anchor modifications to /etc/ssl/local
/usr/libexec/make-ca/copy-trust-modifications
# Update trust stores
/usr/sbin/make-ca -r
EOF

mkdir p11-build
cd p11-build
meson setup .. \
    --prefix=/usr \
    --buildtype=release \
    -D trust_paths=/etc/pki/anchors
ninja
DESTDIR="$STAGE" ninja install

# Ship update-ca-certificates inside the package (relative target).
ln -sfv ../libexec/p11-kit/trust-extract-compat \
    "$STAGE/usr/bin/update-ca-certificates"

cd "$YUER"
PARAMS=$(python3 ./scripts/pack-deps.py "$STAGE")
echo "params: $PARAMS"
./scripts/yuer pack "$STAGE" $PARAMS --out "$OUT"
ls -la "$OUT/$NAME"-1.*.chun
