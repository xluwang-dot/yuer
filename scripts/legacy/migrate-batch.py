#!/usr/bin/env python3
"""Batch-migrate schema=1 old packages to schema=2 (one-shot: archive after use,
never shipped in dist).

Data sources:

- ``--list``   the core list (coded-D.txt): provides layer/deps/form, used to
  derive class and depends.
- ``--pkgdb``  the target image's ``/var/lib/yuer/pkgdb.json``: installed
  package names (this batch's roster).
- ``--old-dir`` directory holding the old ``.chun`` files (schema=1, no magic).

Derivation rules (aligned with section 14 of the list):

- ``class``: layer ``ports`` -> ``port``, everything else (core-host/core-build/
  core-min/core-standard/core-optional) -> ``core``; packages outside the list
  (e.g. rpcsvc-proto) default to ``core``.
- ``depends.required``: the list's deps column plus implicit Glibc (the section
  14.1 scope), then mapped to **real package names** (e.g. Elfutils -> libelf,
  D-Bus -> dbus), finally keeping only packages already installed in this
  batch; dependencies not yet installed go into the note and never into the
  manifest (otherwise the install would be rejected).
- ``hooks``: non-empty ``info_files`` -> postinstall ``install-info`` /
  preremove ``install-info-remove``; top-level shared libs
  (``usr/lib/*.so*``) -> ``ldconfig`` in both phases.
- Version constraints are never written (no version derivation during
  migration).

Usage::

    python3 scripts/legacy/migrate-batch.py --dry-run
    python3 scripts/legacy/migrate-batch.py --out /tmp/opencode/pkg-schema2 \\
        --tsv /tmp/opencode/migrate-args.tsv
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
YUER = os.path.dirname(os.path.dirname(HERE))
ROOT = os.path.dirname(YUER)

sys.path.insert(0, YUER)
sys.path.insert(0, os.path.join(ROOT, "dist"))

import check_core as cc  # noqa: E402

TOP_SO = re.compile(r"^usr/lib/[^/]+\.so(\.\d+)*$")


def _load_migrate():
    path = os.path.join(HERE, "migrate-schema2.py")
    spec = importlib.util.spec_from_file_location("migrate_schema2", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def read_manifest(path: str) -> dict:
    with tarfile.open(path, "r:xz") as tf:
        member = tf.getmember("manifest.json")
        return json.loads(tf.extractfile(member).read())


def has_top_shared_lib(files: list[dict]) -> bool:
    return any(
        row.get("kind") == "file" and TOP_SO.match(row.get("path", ""))
        for row in files
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--list", default=os.path.join(ROOT, "dist", "chunos-core-packages.md"))
    ap.add_argument("--pkgdb", default="/mnt/img_lfs/var/lib/yuer/pkgdb.json")
    ap.add_argument("--old-dir", default="/tmp/opencode/old-pkgs/pkgs")
    ap.add_argument("--out", default="/tmp/opencode/pkg-schema2")
    ap.add_argument("--tsv", default="", help="write migration arguments to a TSV for manual audit")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    rows, _ = cc.parse(args.list)
    by_norm = {norm(r.name): r for r in rows}
    with open(args.pkgdb, encoding="utf-8") as fh:
        db = json.load(fh)["packages"]
    installed = set(db)

    # list name -> real package name (dependencies must use the real name, since
    # install matches by name)
    rev: dict[str, str] = {}
    for inst in installed:
        row = by_norm.get(norm(inst))
        if row is None and inst == "libelf":
            row = by_norm.get("elfutils")
        if row is not None:
            rev[row.name] = inst
    if "Elfutils" in by_norm and "libelf" in installed:
        rev.setdefault("Elfutils", "libelf")

    # old package index: (name, version, release, arch) -> path
    old_index: dict[tuple, str] = {}
    manifests: dict[str, dict] = {}
    for fn in sorted(os.listdir(args.old_dir)):
        if not fn.endswith(".chun"):
            continue
        path = os.path.join(args.old_dir, fn)
        doc = read_manifest(path)
        key = (doc["name"], str(doc["version"]), int(doc.get("release", 1)),
               str(doc.get("arch", "")))
        old_index[key] = path
        manifests[path] = doc

    mig = _load_migrate() if not args.dry_run else None
    records: list[dict] = []
    skipped: list[str] = []

    for inst in sorted(installed):
        entry = db[inst]
        key = (inst, str(entry["version"]), int(entry.get("release", 1)),
               str(entry.get("arch", "")))
        src = old_index.get(key)
        if src is None:
            skipped.append(f"{inst}: old package not found for {key}")
            continue
        old = manifests[src]

        row = by_norm.get(norm(inst))
        if row is None and inst == "libelf":
            row = by_norm.get("elfutils")
        class_ = "port" if (row is not None and row.layer == "ports") else "core"

        deps = set(row.deps) if row is not None else set()
        if row is None or (
            row.name not in cc.NO_IMPLICIT_GLIBC
            and row.form != "sub"
            and row.name != "Glibc"
        ):
            deps |= set(cc.IMPLICIT_DEPS)
        required = sorted(
            {rev[d] for d in deps if d in rev and rev[d] != inst}
        )
        dropped = sorted(d for d in deps if d not in rev)

        post: list[str] = []
        pre: list[str] = []
        if old.get("info_files"):
            post.append("install-info")
            pre.append("install-info-remove")
        if has_top_shared_lib(old.get("files") or []):
            post.append("ldconfig")
            pre.append("ldconfig")

        note = ""
        if dropped:
            note = "dependencies not installed (not written to manifest): " + ",".join(dropped)
        if row is None:
            note = (note + "; " if note else "") + "no matching list row, defaulted to core"

        record = {
            "package": inst,
            "version": old["version"],
            "class": class_,
            "required": required,
            "post": post,
            "pre": pre,
            "note": note,
            "src": src,
        }
        records.append(record)

        if not args.dry_run:
            target = mig.migrate(
                src,
                class_=class_,
                out_dir=args.out,
                depends_required=required,
                depends_optional=[],
                hooks_postinstall=post,
                hooks_preremove=pre,
                source=None,
            )
            print(f"[OK] {inst:<14} -> {os.path.basename(target)}")

    if args.tsv:
        with open(args.tsv, "w", encoding="utf-8") as fh:
            fh.write("package\tversion\tclass\tdepends_required\thooks_post\thooks_pre\tnote\n")
            for rec in records:
                fh.write("%s\t%s\t%s\t%s\t%s\t%s\t%s\n" % (
                    rec["package"], rec["version"], rec["class"],
                    ",".join(rec["required"]) or "-",
                    ",".join(rec["post"]) or "-",
                    ",".join(rec["pre"]) or "-",
                    rec["note"],
                ))

    print(f"\npackages {len(records)}  output {args.out if not args.dry_run else '(dry-run)'}")
    by_class: dict[str, int] = {}
    for rec in records:
        by_class[rec["class"]] = by_class.get(rec["class"], 0) + 1
    print("  class:", by_class)
    print("  with deps:", sum(1 for r in records if r["required"]),
          " with ldconfig:", sum(1 for r in records if "ldconfig" in r["post"]),
          " with info:", sum(1 for r in records if "install-info" in r["post"]))
    for rec in records:
        if rec["note"]:
            print(f"  note {rec['package']}: {rec['note']}")
    for msg in skipped:
        print("  [SKIP]", msg)
    return 0 if not skipped else 1


if __name__ == "__main__":
    raise SystemExit(main())
