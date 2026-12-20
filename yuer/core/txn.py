"""Transaction ids and state-machine snapshots (FR-009, 04 section 6).

A transaction id looks like ``20261115-104154-init``:
``YYYYMMDD-HHMMSS-<op>-<slug>``. Lexicographic order equals chronological order,
which the audit chain relies on.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from .. import AUDIT_SCHEMA
from .audit import now_iso
from .jsonio import atomic_write_json, load_json
from .paths import Paths

_SLUG = re.compile(r"[^a-z0-9]+")

PHASES = (
    "probe",
    "decide",
    "fetch",
    "assemble",
    "record",
    "trigger",
    "done",
)


def slugify(text: str, limit: int = 20) -> str:
    slug = _SLUG.sub("-", text.lower()).strip("-")
    return slug[:limit] or "txn"


_STAMP = "%Y%m%d-%H%M%S"


def new_txn_id(paths: Paths, op: str, target: str = "") -> str:
    """Generate a transaction id, guaranteed strictly greater than every
    existing timestamp.

    The audit chain links transactions in lexicographic order of their ids, but
    ``datetime.now()`` only has second precision: an ``init`` followed by an
    ``install`` within the same second would sort ``install`` first and split
    the chain. So the timestamp is pushed to the existing maximum +1 second,
    preserving the "lexicographic order == chronological order" invariant.
    """
    stamp = datetime.now().strftime(_STAMP)
    try:
        existing = [n[:-6] for n in os.listdir(paths.audit_dir) if n.endswith(".jsonl")]
    except OSError:
        existing = []
    stamps = [name[:15] for name in existing if len(name) >= 15 and name[8] == "-"]
    if stamps:
        latest = max(stamps)
        if stamp <= latest:
            try:
                bump = datetime.strptime(latest, _STAMP) + timedelta(seconds=1)
            except ValueError:
                bump = datetime.now()
            stamp = bump.strftime(_STAMP)
    base = f"{stamp}-{slugify(op, 12)}"
    if target:
        base += f"-{slugify(target)}"
    candidate, n = base, 2
    while os.path.exists(os.path.join(paths.audit_dir, f"{candidate}.jsonl")):
        candidate = f"{base}-{n}"
        n += 1
    return candidate


@dataclass
class Transaction:
    paths: Paths
    txn: str
    state: dict[str, Any]

    @classmethod
    def new(cls, paths: Paths, txn: str, op: str, argv: list[str]) -> "Transaction":
        return cls(
            paths=paths,
            txn=txn,
            state={
                "schema": AUDIT_SCHEMA,
                "txn": txn,
                "op": op,
                "argv": argv,
                "phase": "probe",
                "steps": {},
                "journal": f"journal/{txn}.jsonl",
                "audit": f"audit/{txn}.jsonl",
                "resumable": True,
                "committed": False,
                "aborted": False,
                "started_at": now_iso(),
                "updated_at": now_iso(),
            },
        )

    @property
    def file(self) -> str:
        return os.path.join(self.paths.state_dir, f"{self.txn}.json")

    def save(self) -> None:
        self.state["updated_at"] = now_iso()
        atomic_write_json(self.file, self.state, mode=0o644)

    def load(self) -> "Transaction":
        self.state = load_json(self.file)
        return self

    def set_phase(self, phase: str) -> None:
        if phase not in PHASES:
            raise ValueError(f"illegal phase: {phase}")
        self.state["phase"] = phase
        self.save()

    def step(self, pkg: str, step: str, **extra: Any) -> None:
        row = {"step": step, "at": now_iso()}
        row.update(extra)
        self.state["steps"][pkg] = row
        self.save()

    def commit(self) -> None:
        self.state.update(
            phase="done", committed=True, resumable=False, aborted=False
        )
        self.save()

    def abort(self) -> None:
        self.state.update(
            phase="abort", committed=False, resumable=False, aborted=True
        )
        self.save()


def state_file(paths: Paths, txn: str) -> str:
    return os.path.join(paths.state_dir, f"{txn}.json")


def load_state(paths: Paths, txn: str) -> dict[str, Any] | None:
    target = state_file(paths, txn)
    if not os.path.isfile(target):
        return None
    return load_json(target)


def unfinished(paths: Paths) -> list[str]:
    """Transactions with a state file that are neither committed nor aborted
    (used by check)."""
    try:
        names = os.listdir(paths.state_dir)
    except FileNotFoundError:
        return []
    out = []
    for name in sorted(names):
        if not name.endswith(".json"):
            continue
        try:
            state = load_json(os.path.join(paths.state_dir, name))
        except Exception:
            out.append(name[: -len(".json")])
            continue
        if not state.get("committed") and not state.get("aborted"):
            out.append(str(state.get("txn") or name[: -len(".json")]))
    return out
