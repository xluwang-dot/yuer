"""Write-ahead journal (FR-020, 02 section 8.3, 04 section 4.3).

Order: ``intent`` -> the actual operation -> ``done``; undoing appends
``undone``. Every entry is fsynced so that after ``kill -9`` it is still
possible to tell "what was planned and what actually happened".
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Iterator

from .jsonio import append_jsonl, iter_jsonl, sha256_file_or_none
from .paths import Paths

ACTS = ("create", "replace", "delete", "keep")
OPS = ("intent", "done", "undone")


@dataclass
class Journal:
    paths: Paths
    # Last seq per txn: avoids re-reading the whole journal on every append (O(n^2)).
    _seq: dict[str, int] = field(default_factory=dict, init=False, repr=False)

    def file(self, txn: str) -> str:
        return os.path.join(self.paths.journal_dir, f"{txn}.jsonl")

    def entries(self, txn: str) -> Iterator[dict[str, Any]]:
        yield from iter_jsonl(self.file(txn))

    def _last_seq(self, txn: str) -> int:
        """Largest seq already in the journal; read only on the first append."""
        last = 0
        for row in self.entries(txn):
            try:
                last = int(row.get("seq", last))
            except (TypeError, ValueError):
                continue
        return last

    def _append(self, txn: str, record: dict[str, Any]) -> dict[str, Any]:
        seq = self._seq.get(txn)
        if seq is None:
            seq = self._last_seq(txn)
        seq += 1
        record = dict(record)
        record["seq"] = seq
        record.setdefault("ts", None)
        clean = {k: v for k, v in record.items() if v is not None}
        append_jsonl(self.file(txn), clean, mode=0o644)
        self._seq[txn] = seq
        return clean

    # ---------- write ----------
    def intent(
        self,
        txn: str,
        act: str,
        path: str,
        *,
        pkg: str | None = None,
        mode: str | None = None,
        backup: str | None = None,
        pre: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        if act not in ACTS:
            raise ValueError(f"illegal act: {act}")
        return self._append(
            txn,
            {
                "op": "intent",
                "act": act,
                "path": path,
                "pkg": pkg,
                "mode": mode,
                "backup": backup,
                "pre": pre,
                "reason": reason,
            },
        )

    def done(self, txn: str, ref: int, sha256: str | None) -> dict[str, Any]:
        return self._append(txn, {"op": "done", "ref": ref, "sha256": sha256})

    def undone(self, txn: str, ref: int, note: str) -> dict[str, Any]:
        return self._append(txn, {"op": "undone", "ref": ref, "note": note})

    # ---------- read ----------
    def pending(self, txn: str) -> list[dict[str, Any]]:
        """Entries with only an intent and no done/undone (crash scene)."""
        rows = list(self.entries(txn))
        finished = {
            int(r["ref"])
            for r in rows
            if r.get("op") in ("done", "undone") and "ref" in r
        }
        return [
            r
            for r in rows
            if r.get("op") == "intent"
            and int(r["seq"]) not in finished
            and r.get("act") != "keep"   # keep means "decided not to land", no done phase
        ]

    def plan(self, txn: str) -> list[dict[str, Any]]:
        rows = list(self.entries(txn))
        intents = [r for r in rows if r.get("op") == "intent"]
        by_seq = {int(r["seq"]): r for r in intents}
        for r in rows:
            if r.get("op") == "done":
                ref = int(r.get("ref"))
                if ref in by_seq:
                    by_seq[ref]["sha256"] = r.get("sha256")
                    by_seq[ref]["_state"] = "done"
            elif r.get("op") == "undone":
                ref = int(r.get("ref"))
                if ref in by_seq:
                    by_seq[ref]["_state"] = "undone"
        for r in intents:
            r.setdefault("_state", "intent")
        return intents

    def verify_path(self, txn: str) -> list[str]:
        """Check ``pre``/``sha256`` against the actual files (no repair)."""
        problems: list[str] = []
        for row in self.plan(txn):
            actual = sha256_file_or_none(
                os.path.join(self.paths.root, row["path"].lstrip("/"))
            )
            want = row.get("sha256")
            if want and actual and want != actual:
                problems.append(
                    f"{row['path']}: recorded {want} does not match actual {actual}"
                )
        return problems
