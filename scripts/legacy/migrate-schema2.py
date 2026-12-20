#!/usr/bin/env python3
"""One-shot migration: schema=1 (no magic) ``.chun`` -> schema=2 + ``CHUNPKG\\0``.

2026-12-17 t0004 S1. **A one-shot script: archive after use, never shipped in
dist, not maintained.**

- No recompilation, no recomputation of file content: only rebuild a schema=2
  manifest from the old one and prepend the 8-byte magic; ``data/`` members are
  copied verbatim (keeping mtime/mode/type/link target).
- ``--class core|port`` must be given explicitly per package (no default, so it
  gets classified right the first time).
- The new package lands at ``outdir/<name>-<version>-<release>.<arch>.chun``.

Usage::

    migrate-schema2.py <old.chun> --class core|port \\
        [--depends a,b] [--optional-deps c] \\
        [--hooks ldconfig,install-info] [--preremove install-info-remove] \\
        [--source-url URL] [--source-sha256 HEX] [-o outdir]
"""

from __future__ import annotations

import argparse
import copy
import datetime
import io
import json
import os
import sys
import tarfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)

from yuer.core import manifest as mf  # noqa: E402
from yuer.core import version as versionlib  # noqa: E402
from yuer.core import chunfile  # noqa: E402


def _utc_stamp(value: str | None) -> str:
    """Old manifest timestamp (may carry +08:00) -> the ISO8601 UTC (``...Z``)
    required by schema=2."""
    if not value:
        return mf._timestamp()
    try:
        dt = datetime.datetime.fromisoformat(value)
    except ValueError:
        return mf._timestamp()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def migrate(
    src: str,
    *,
    class_: str,
    out_dir: str,
    depends_required: list[str],
    depends_optional: list[str],
    hooks_postinstall: list[str],
    hooks_preremove: list[str],
    source: dict[str, str] | None,
) -> str:
    with open(src, "rb") as probe:
        head = probe.read(len(chunfile.MAGIC))
    if head == chunfile.MAGIC:
        raise SystemExit(f"{src}: already has magic (schema=2), no migration needed")
    with tarfile.open(src, "r:xz") as tf:
        member = tf.getmember("manifest.json")
        old = json.loads(tf.extractfile(member).read())

        info_files: list[str] = []
        for raw in old.get("info_files") or []:
            if not isinstance(raw, str):
                continue
            info_files.append(
                raw if raw.startswith("usr/") else f"usr/share/info/{raw}"
            )

        doc: dict = {
            "schema": mf.SCHEMA,
            "name": old["name"],
            "version": old["version"],
            "release": int(old.get("release", 1)),
            "arch": old.get("arch") or mf.arch_name(),
            "prefix": old.get("prefix", "/"),
            "class": class_,
            "created_at": _utc_stamp(old.get("created_at")),
            "packaged_at": mf._timestamp(),
            "packager": old.get("packager") or "yuer migrate",
        }
        if source:
            doc["source"] = source
        if old.get("description"):
            doc["description"] = old["description"]
        doc["depends"] = {
            "required": list(depends_required),
            "optional": list(depends_optional),
        }
        doc["provides"] = []
        doc["conflicts"] = []
        doc["replaces"] = []
        doc["hooks"] = {
            "postinstall": list(hooks_postinstall),
            "preremove": list(hooks_preremove),
        }
        doc["info_files"] = info_files
        rows = old.get("files") or []
        for row in rows:
            mode = row.get("mode") if isinstance(row, dict) else None
            if not isinstance(mode, int):
                continue
            if mode & 0o4000:
                row["suid"] = True
            if mode & 0o2000:
                row["sgid"] = True
        doc["files_count"] = old.get("files_count")
        doc["files_digest"] = old.get("files_digest")
        doc["files"] = rows

        problems = mf.validate(doc)
        if problems:
            raise SystemExit("migrated manifest is invalid: " + "; ".join(problems))

        name = f"{doc['name']}-{doc['version']}-{doc['release']}.{doc['arch']}.chun"
        target = os.path.abspath(os.path.join(out_dir, name))
        os.makedirs(os.path.dirname(target), exist_ok=True)

        payload = json.dumps(
            doc, ensure_ascii=False, indent=2
        ).encode("utf-8") + b"\n"
        with chunfile.create_archive(target) as out_tf:
            meta = tarfile.TarInfo("manifest.json")
            meta.size = len(payload)
            meta.mode = 0o644
            meta.uid = meta.gid = 0
            meta.uname = meta.gname = "root"
            out_tf.addfile(meta, io.BytesIO(payload))
            for entry in tf.getmembers():
                if entry.name in ("manifest.json", "./manifest.json"):
                    continue
                item = copy.copy(entry)
                item.offset = 0
                item.offset_data = 0
                if entry.isfile():
                    out_tf.addfile(item, tf.extractfile(entry))
                elif entry.isdir() or entry.issym():
                    out_tf.addfile(item)
                elif entry.islnk():
                    # Hard links expand into independent regular files (schema=2
                    # only accepts file/dir/symlink; the old manifest itself
                    # recorded hard links as kind=file with their own sha256).
                    link_target = tf.getmember(entry.linkname)
                    item.type = tarfile.REGTYPE
                    item.linkname = ""
                    item.size = link_target.size
                    out_tf.addfile(item, tf.extractfile(entry))
                else:
                    raise SystemExit(f"unsupported tar member type: {entry.name}")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package")
    parser.add_argument("--class", dest="class_", required=True,
                        choices=sorted(mf.CLASSES))
    parser.add_argument("--depends", default="")
    parser.add_argument("--optional-deps", dest="optional_deps", default="")
    parser.add_argument("--hooks", default="")
    parser.add_argument("--preremove", default="")
    parser.add_argument("--source-url", dest="source_url", default="")
    parser.add_argument("--source-sha256", dest="source_sha256", default="")
    parser.add_argument("-o", "--out", dest="out_dir", default=".")
    args = parser.parse_args(argv)

    for spec in _csv(args.depends) + _csv(args.optional_deps):
        name, op, want = versionlib.parse(spec)
        if not name:
            raise SystemExit(f"illegal dependency expression: {spec!r}")

    source = None
    if args.source_url:
        source = {"url": args.source_url}
        if args.source_sha256:
            digest = args.source_sha256
            if not digest.startswith("sha256:"):
                digest = "sha256:" + digest
            source["sha256"] = digest

    target = migrate(
        args.package,
        class_=args.class_,
        out_dir=args.out_dir,
        depends_required=_csv(args.depends),
        depends_optional=_csv(args.optional_deps),
        hooks_postinstall=_csv(args.hooks),
        hooks_preremove=_csv(args.preremove),
        source=source,
    )
    print(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
