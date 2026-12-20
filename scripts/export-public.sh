#!/bin/sh
# Export an English-only public copy of this repository to ../yuer-public.
#
# The development repo (this one) keeps Chinese docs (docs/, tasker/, AGENTS.md)
# and its own history; the public copy is a fresh single-commit English tree:
# code + README + tests + scripts only.
#
# Usage:
#   scripts/export-public.sh "yuer 0.3.0: description of the change"
set -e

REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DEST="$REPO/../yuer-public"
MSG=${1:-"yuer: update"}

if [ ! -d "$REPO/.git" ]; then
    echo "export-public: $REPO is not a git repository" >&2
    exit 1
fi

rm -rf "$DEST"
mkdir -p "$DEST"
cd "$REPO"
tar cf - \
    --exclude=.git \
    --exclude=docs \
    --exclude=tasker \
    --exclude=AGENTS.md \
    --exclude=dist \
    --exclude=stage \
    --exclude=VERSION \
    --exclude=__pycache__ \
    --exclude='*.pyc' \
    --exclude='.pytest_cache' \
    --exclude='*.egg-info' \
    --exclude=build \
    --exclude=.venv \
    . | tar xf - -C "$DEST"

# The public copy must stay free of CJK characters.
if grep -rlP '[\x{4e00}-\x{9fff}]' "$DEST" 2>/dev/null; then
    echo "export-public: CJK text found in the public copy, aborting" >&2
    exit 1
fi

cd "$DEST"
if [ ! -d .git ]; then
    git init -b main -q
fi
git add -A
if git diff --cached --quiet; then
    echo "export-public: no changes"
else
    git commit -q -m "$MSG"
    echo "export-public: committed -> $DEST"
fi
git log --oneline -1
