"""pkgdb reading and writing (04 section 4).

The ledger schema is pinned by ``PKGDB_SCHEMA``: **2** since 2026-12-20 (install
facts plus the package's verbatim credential). v1 ledgers are no longer read
compatibly; they are upgraded by the one-shot script
``scripts/legacy/upgrade-ledger-v2.py``. Any other version is rejected.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from .. import PKGDB_SCHEMA
from .errors import NotReady
from .jsonio import atomic_write_json, load_json
from .paths import Paths


class LedgerUpgradeRequired(NotReady):
    """Ledger version is not the current ``PKGDB_SCHEMA`` (the one-shot
    upgrade script must be run)."""


@dataclass
class PkgDB:
    paths: Paths

    def new(self) -> dict[str, Any]:
        return {
            "schema": PKGDB_SCHEMA,
            "updated_at": None,
            "audit_head": "genesis",
            "packages": {},
        }

    def load(self) -> dict[str, Any]:
        self.paths.require_initialized()
        db = load_json(self.paths.pkgdb)
        schema = db.get("schema")
        if schema != PKGDB_SCHEMA:
            raise LedgerUpgradeRequired(
                f"ledger schema={schema!r}, only {PKGDB_SCHEMA} is supported: "
                f"{self.paths.pkgdb}\n"
                "  one-shot upgrade: python3 scripts/legacy/upgrade-ledger-v2.py "
                f"--root {self.paths.root}"
            )
        return db

    def save(self, db: dict[str, Any]) -> None:
        from .audit import now_iso

        db["schema"] = PKGDB_SCHEMA
        db["updated_at"] = now_iso()
        atomic_write_json(self.paths.pkgdb, db, mode=0o644)

    def exists(self) -> bool:
        return os.path.isfile(self.paths.pkgdb)
