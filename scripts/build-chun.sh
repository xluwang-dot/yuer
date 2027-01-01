#!/bin/sh
# Build the yuer bootstrap ("package 0") .chun into dist/ (system layout).
#
# Layout inside the package:
#   /usr/bin/yuer                         launcher (python3 -B -m yuer)
#   /usr/lib/yuer/yuer/                   Python package
#   /usr/lib/yuer/scripts/{yuer,pack-deps.py}
#   /usr/lib/yuer/config.default.json     config template (always updated)
#   /etc/yuer/config.json                 default config (D13: kept if present)
#   /usr/share/yuer/actions/yuer/postinstall.sh   reminder when config was kept
#   /usr/share/doc/yuer/{README.md,LICENSE}
#
# Called by scripts/make-dist.py after every version bump; can also be run
# directly.  Overridable: DIST, YUER_DEFAULT_REPO, YUER_DEFAULT_WORKSPACE.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DIST=${DIST:-$ROOT/dist}
VERSION=$(PYTHONPATH="$ROOT" python3 -B -c 'import yuer; print(yuer.__version__)')
DEFAULT_REPO=${YUER_DEFAULT_REPO:-http://192.168.1.165:8888}
DEFAULT_WORKSPACE=${YUER_DEFAULT_WORKSPACE:-/root/yuer_workspace}

TMP=$(mktemp -d "${TMPDIR:-/tmp}/yuer-chun.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
STAGE="$TMP/yuer-$VERSION"       # yuer pack derives name/version from basename
mkdir -p "$STAGE/usr/lib/yuer/scripts" "$STAGE/usr/bin" \
         "$STAGE/etc/yuer" "$STAGE/usr/share/doc/yuer" \
         "$STAGE/usr/share/yuer/actions/yuer"

# Python package (no bytecode caches)
cp -a "$ROOT/yuer" "$STAGE/usr/lib/yuer/yuer"
find "$STAGE/usr/lib/yuer/yuer" -name __pycache__ -type d -prune -exec rm -rf {} +
find "$STAGE/usr/lib/yuer/yuer" \( -name '*.pyc' -o -name '*.pyo' \) -delete

# Repo/build helpers used by chunosbook build.sh ($YUER/scripts/...)
install -m 755 "$ROOT/scripts/yuer" "$STAGE/usr/lib/yuer/scripts/yuer"
install -m 755 "$ROOT/scripts/pack-deps.py" "$STAGE/usr/lib/yuer/scripts/pack-deps.py"

# System launcher (no YUER_HOME: config.json drives the workspace)
cat > "$STAGE/usr/bin/yuer" <<'WRAP'
#!/bin/sh
export PYTHONPATH="/usr/lib/yuer${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONDONTWRITEBYTECODE=1
exec python3 -B -m yuer "$@"
WRAP
chmod 755 "$STAGE/usr/bin/yuer"

# Config template + default /etc config
cat > "$STAGE/usr/lib/yuer/config.default.json" <<JSON
{
  "config_schema": 1,
  "repo": "$DEFAULT_REPO",
  "workspace_dir": "$DEFAULT_WORKSPACE"
}
JSON
chmod 644 "$STAGE/usr/lib/yuer/config.default.json"
cp "$STAGE/usr/lib/yuer/config.default.json" "$STAGE/etc/yuer/config.json"
chmod 644 "$STAGE/etc/yuer/config.json"

# Post-install reminder (no triggers: every yuer install shows it; safe to I)
cat > "$STAGE/usr/share/yuer/actions/yuer/postinstall.sh" <<'REMIND'
#!/bin/sh
# yuer post-install reminder (read-only: this script changes nothing).
# /etc/yuer/config.json is kept when it already exists (D13). Config v1 keys:
#   "config_schema": 1
#   "workspace_dir": "/sources/workspace" (chroot) or "/root/yuer_workspace" (default)
# Compare the kept file with the packaged template:
#   diff -u /etc/yuer/config.json /usr/lib/yuer/config.default.json
echo "yuer: review /etc/yuer/config.json (existing file is kept on upgrade)." >&2
echo "      template: /usr/lib/yuer/config.default.json" >&2
echo "      add/update: workspace_dir (e.g. /sources/workspace or /root/yuer_workspace)" >&2
REMIND
chmod 644 "$STAGE/usr/share/yuer/actions/yuer/postinstall.sh"

install -m 644 "$ROOT/README.md" "$ROOT/LICENSE" "$STAGE/usr/share/doc/yuer/"

mkdir -p "$DIST"
"$ROOT/scripts/yuer" pack "$STAGE" \
    --class core --depends "python>=3.11" \
    --optional-deps "binutils,patchelf,zstd" \
    --out "$DIST"
