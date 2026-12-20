#!/bin/sh
# Export an English-only public copy of this repository to ../yuer-public.
#
# The development repo (this one) keeps Chinese docs (docs/, tasker/, AGENTS.md)
# and its own history; the public copy carries only code + README + LICENSE +
# tests + scripts, so its history stays free of CJK text.
#
# The two repos evolve in step: run this after each development commit and the
# public repo gains one English commit for it (its own history, never rewritten).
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

mkdir -p "$DEST"
# Replace everything except .git so the public history accumulates instead of
# being rebuilt (git add -A then picks up deletions too).
find "$DEST" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +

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

# The public copy must stay free of CJK characters (git objects excluded: they
# are compressed binaries, not content).
if grep -rlP --exclude-dir=.git '[\x{4e00}-\x{9fff}]' "$DEST" 2>/dev/null; then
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
