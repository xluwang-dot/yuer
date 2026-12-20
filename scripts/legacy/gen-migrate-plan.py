#!/usr/bin/env python3
"""Generate a migration plan from the core list (coded-D.txt) plus the LFS
chapter 8 chapter table.

Usage:
    python3 scripts/legacy/gen-migrate-plan.py \\
        --list coded-D.txt --chapters /tmp/opencode/ch8-extract.md \\
        -o dist/migrate-plan.tsv

Output columns:
    order | package | chapter | layer | class | depends | note

- class: layer core-* -> core, ports -> port (yuer only has two classes).
- depends: the list's deps column plus implicit Glibc (the section 14.1 scope),
  then **filtered down to this batch**, otherwise the install would be rejected
  for a missing dependency. External dependencies go into the note for
  reference.
- order: topologically sorted by dependency so prerequisites like glibc are
  migrated first.
"""

from __future__ import annotations

import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # 14_lfs/
sys.path.insert(0, os.path.join(ROOT, "dist"))

import check_core as cc  # noqa: E402

# LFS chapter 8 slug -> core list package name (non-default mappings)
EXTRA = {
    "libelf": "Elfutils",
    "python": "Python",
    "procps": "Procps-ng",
    "dbus": "D-Bus",
    "util-linux": "Util-linux",
    "man-pages": "Man-pages",
    "iana-etc": "Iana-Etc",
    "flit-core": "Flit-Core",
    "man-db": "Man-db",
}
NONPKG = {
    "ch-system-introduction", "ch-system-pkgmgt", "ch-system-aboutdebug",
    "ch-system-stripping", "ch-system-cleanup",
}


def chapters(path: str) -> list[str]:
    text = open(path, encoding="utf-8").read()
    slugs = re.findall(r"^## (ch-system-[A-Za-z0-9-]+)", text, re.M)
    return [s for s in slugs if s not in NONPKG]


def guess(slug: str) -> str:
    s = slug[len("ch-system-"):]
    if s.lower() in EXTRA:
        return EXTRA[s.lower()]
    return s[0].upper() + s[1:]


def norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", default=os.path.join(ROOT, "dist", "chunos-core-packages.md"))
    ap.add_argument("--chapters", required=True)
    ap.add_argument("-o", "--out", default=os.path.join(ROOT, "dist", "migrate-plan.tsv"))
    args = ap.parse_args()

    rows, meta = cc.parse(args.list)
    by = {r.name: r for r in rows}
    lookup = {norm(n): n for n in by}

    pairs = []
    for slug in chapters(args.chapters):
        cand = guess(slug)
        name = cand if cand in by else lookup.get(norm(cand))
        if name is None:
            print(f"[SKIP] {slug}: no matching package in the list", file=sys.stderr)
            continue
        pairs.append((slug, name))

    batch = {n for _, n in pairs}
    records = []
    for slug, name in pairs:
        r = by[name]
        deps = list(r.deps)
        if name not in cc.NO_IMPLICIT_GLIBC and r.form != "sub" and name != "Glibc":
            deps = sorted(set(deps) | set(cc.IMPLICIT_DEPS))
        kept = [d for d in deps if d in batch]
        outside = [d for d in deps if d not in batch]
        note = "external dependencies not in this batch: " + ",".join(outside) if outside else ""
        records.append({
            "package": name,
            "chapter": slug,
            "layer": r.layer,
            "class": "port" if r.layer == "ports" else "core",
            "deps": kept,
            "note": note,
        })

    # topological sort (within this batch)
    order: list[dict] = []
    pending = {rec["package"]: rec for rec in records}
    done: set[str] = set()
    while pending:
        progressed = False
        for name in sorted(pending):
            if all(d in done or d == name for d in pending[name]["deps"]):
                order.append(pending.pop(name))
                done.add(name)
                progressed = True
        if not progressed:
            print("[WARN] dependency cycle detected, remaining in original order: " + ",".join(sorted(pending)),
                  file=sys.stderr)
            order.extend(pending.values())
            break

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("order\tpackage\tchapter\tlayer\tclass\tdepends\tnote\n")
        for i, rec in enumerate(order, 1):
            fh.write("%d\t%s\t%s\t%s\t%s\t%s\t%s\n" % (
                i, rec["package"], rec["chapter"], rec["layer"], rec["class"],
                ",".join(rec["deps"]) or "-", rec["note"],
            ))

    stats: dict[str, int] = {}
    for rec in order:
        stats[rec["layer"]] = stats.get(rec["layer"], 0) + 1
    print(f"packages {len(order)}  ->  {args.out}")
    for layer in cc.LAYERS:
        if stats.get(layer):
            print(f"  {layer:<14} {stats[layer]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
