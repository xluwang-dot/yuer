#!/usr/bin/env python3
"""One-shot upgrade script: yuer ledger schema=1 -> schema=2 (2026-12-20).

**A one-shot script — not part of the yuer CLI, no backward compatibility
maintained.** The new yuer only reads and writes schema=2 and rejects any
ledger it does not recognize; an old ledger can be upgraded exactly once with
this script.

What the upgrade keeps (install facts plus the package's verbatim credential):

- Kept: ``name`` ``version`` ``release`` ``arch`` ``prefix`` ``installed_at``
  ``txn`` ``files_count`` ``files_digest`` ``manifest_digest`` ``files``;
- Added: ``manifest`` (digest of the ``manifest.json`` archived at install
  time). Old entries have no archive -> left as ``null``, **never forged**; a
  later reinstall fills it in;
- Dropped (semantic copies, belonging to the package text / distribution layer):
  ``class`` ``depends`` ``hooks`` ``description`` ``created_at``
  ``packaged_at`` ``packager`` ``source`` ``info_files`` etc.

Flow: verify audit chain consistency -> transaction ``upgrade`` (audit begin) ->
back up the old ``pkgdb.json`` to ``backup/<txn>/`` -> atomically write v2 ->
audit commit (chain tail written back to ``pkgdb.audit_head``) -> transaction
commit. The audit chain and the ``files/`` / ``manifest/`` text ledgers are not
touched at all.

Usage::

    upgrade-ledger-v2.py [--root DIR] [--dry-run]

``--root`` defaults to ``/`` (run directly inside the chroot); ``--dry-run``
only prints the number of entries and digests that would be migrated, writing
nothing.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)

from yuer import PKGDB_SCHEMA  # noqa: E402
from yuer.core.audit import Audit  # noqa: E402
from yuer.core.jsonio import (  # noqa: E402
    atomic_write_json,
    load_json,
    sha256_hex,
)
from yuer.core.paths import Paths  # noqa: E402
from yuer.core.store import PkgDB  # noqa: E402
from yuer.core.txn import Transaction, new_txn_id  # noqa: E402

OLD_SCHEMA = 1
ENTRY_FACT_KEYS = (
    "version",
    "release",
    "arch",
    "prefix",
    "installed_at",
    "txn",
    "files_count",
    "files_digest",
    "manifest_digest",
)
ROW_KEYS = ("path", "kind", "mode", "sha256", "link", "suid", "sgid")
SEMANTIC_KEYS = (
    "class",
    "depends",
    "hooks",
    "description",
    "created_at",
    "packaged_at",
    "packager",
    "source",
    "info_files",
    "provides",
    "conflicts",
    "replaces",
)


class UpgradeError(RuntimeError):
    """Ledger does not meet the upgrade preconditions or is structurally broken."""


def _digest(obj: object) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return "sha256:" + sha256_hex(raw)


def _project_files(name: str, rows: object) -> list[dict[str, object]]:
    if not isinstance(rows, list):
        raise UpgradeError(f"{name}: files is not an array")
    out: list[dict[str, object]] = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise UpgradeError(f"{name}: files[{index}] is not an object")
        path = row.get("path")
        kind = row.get("kind")
        if not isinstance(path, str) or not path or not isinstance(kind, str):
            raise UpgradeError(f"{name}: files[{index}] missing path/kind")
        item = {key: row[key] for key in ROW_KEYS if key in row}
        out.append(item)
    return out


def _project_entry(name: str, entry: object) -> dict[str, object]:
    if not isinstance(entry, dict):
        raise UpgradeError(f"{name}: entry is not an object")
    if "files" not in entry:
        raise UpgradeError(f"{name}: missing files")
    out: dict[str, object] = {"name": name}
    for key in ENTRY_FACT_KEYS:
        if key in entry:
            out[key] = entry[key]
    # Digest of the manifest archive made at install time: v1 has no archive ->
    # left null, never forged.
    out["manifest"] = None
    out["files"] = _project_files(name, entry["files"])
    return out


def upgrade(root: str, *, dry_run: bool = False) -> dict[str, object]:
    paths = Paths(root)
    if not os.path.isfile(paths.pkgdb):
        raise UpgradeError(f"ledger missing: {paths.pkgdb}")
    db = load_json(paths.pkgdb)
    if not isinstance(db, dict):
        raise UpgradeError("pkgdb.json is not a JSON object")
    schema = db.get("schema")
    if schema == PKGDB_SCHEMA:
        return {"upgraded": False, "reason": f"already at schema={PKGDB_SCHEMA}", "packages": len(db.get("packages") or {})}
    if schema != OLD_SCHEMA:
        raise UpgradeError(f"unknown ledger schema={schema!r} (only {OLD_SCHEMA} -> {PKGDB_SCHEMA} supported)")

    audit = Audit(paths)
    audit_head = db.get("audit_head")
    if audit_head is None:
        raise UpgradeError("ledger lacks audit_head (the external audit anchor); upgrade refused")
    problems = audit.verify(audit_head)
    if problems:
        raise UpgradeError(
            "audit chain verification failed, upgrade refused:\n  "
            + "\n  ".join(str(problem) for problem in problems[:10])
        )

    packages = db.get("packages")
    if not isinstance(packages, dict):
        raise UpgradeError("ledger packages is not an object")
    projected: dict[str, object] = {}
    dropped: set[str] = set()
    for name in sorted(packages):
        entry = packages[name]
        if isinstance(entry, dict):
            dropped |= set(entry) & set(SEMANTIC_KEYS)
        projected[name] = _project_entry(name, entry)

    new_db = {
        "schema": PKGDB_SCHEMA,
        "updated_at": db.get("updated_at"),
        "audit_head": audit_head,
        "packages": projected,
    }
    summary: dict[str, object] = {
        "upgraded": not dry_run,
        "dry_run": dry_run,
        "schema_before": schema,
        "schema_after": PKGDB_SCHEMA,
        "packages": len(projected),
        "dropped_keys": sorted(dropped),
        "digest_before": _digest(db),
        "digest_after": _digest(new_db),
        "pkgdb": paths.pkgdb,
    }
    if dry_run:
        return summary

    txn = new_txn_id(paths, "upgrade", "ledger")
    state = Transaction.new(paths, txn, "upgrade", sys.argv)
    state.save()
    backup = os.path.join(paths.backup_dir, txn, "pkgdb.json")
    os.makedirs(os.path.dirname(backup), exist_ok=True)
    shutil.copy2(paths.pkgdb, backup)
    ledger_info = {
        "rule": "ledger-v2",
        "schema_before": schema,
        "schema_after": PKGDB_SCHEMA,
        "packages": len(projected),
        "dropped_keys": sorted(dropped),
        "digest_before": summary["digest_before"],
        "digest_after": summary["digest_after"],
        "backup": os.path.relpath(backup, paths.root),
    }
    try:
        audit.append(
            txn,
            "upgrade",
            phase="begin",
            reason=f"ledger schema {schema} -> {PKGDB_SCHEMA} ({len(projected)} entries)",
            extra={"ledger": ledger_info},
        )
        new_db["audit_head"] = audit_head
        PkgDB(paths).save(new_db)
        committed = audit.append(
            txn,
            "upgrade",
            phase="commit",
            reason=f"migrated {len(projected)} entries, dropped semantic fields",
            extra={"ledger": ledger_info},
        )
        new_db["audit_head"] = committed["hash"]
        PkgDB(paths).save(new_db)
        state.commit()
    except BaseException as exc:
        # Failure rollback: restore the ledger to v1 and align the external
        # anchor with the abort record (the script can be rerun).
        aborted = None
        try:
            aborted = audit.append(
                txn, "upgrade", phase="abort", reason=f"upgrade failed: {exc}"
            )
        except Exception:  # noqa: BLE001 - if even the audit cannot be written, keep the original exception
            pass
        if aborted is not None:
            try:
                current = load_json(paths.pkgdb)
                if current.get("schema") != OLD_SCHEMA:
                    shutil.copy2(backup, paths.pkgdb)
                    current = load_json(paths.pkgdb)
                current["audit_head"] = aborted["hash"]
                atomic_write_json(paths.pkgdb, current, mode=0o644)
            except Exception:  # noqa: BLE001 - best-effort rollback, keep the original exception
                pass
        try:
            state.abort()
        except Exception:  # noqa: BLE001
            pass
        raise
    summary["txn"] = txn
    summary["backup"] = backup
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="one-shot upgrade of the yuer ledger schema=1 -> schema=2"
    )
    parser.add_argument("--root", default="/",
                        help="target system root (default /; tests use a temp dir)")
    parser.add_argument("--dry-run", action="store_true", dest="dry_run",
                        help="report only, write nothing")
    args = parser.parse_args(argv)
    try:
        result = upgrade(args.root, dry_run=args.dry_run)
    except UpgradeError as exc:
        print(f"upgrade failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
