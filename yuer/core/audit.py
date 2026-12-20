"""Audit ledger (FR-019 / NFR-014, 02 section 8, 04 section 4.4).

Structure:
- one ``audit/<txn>.jsonl`` per transaction, append-only;
- every record carries ``prev`` and ``hash``, with
  ``hash = sha256(prev + "\\n" + canonical(body))``;
- ``audit/head`` holds the chain tail (live);
- ``pkgdb.audit_head`` is aligned at commit time (the external anchor).

Verification order: files sorted by transaction id -> consecutive seq inside a
file -> ``prev`` links across files -> tail == head == pkgdb.audit_head.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable, Iterator

from .. import AUDIT_SCHEMA
from .jsonio import (
    append_jsonl,
    atomic_write_text,
    canonical,
    digest,
    iter_jsonl,
    load_json,
    sha256_hex,
)
from .paths import Paths

GENESIS = "genesis"


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def current_actor() -> dict[str, Any]:
    """Who is operating (the actor field of FR-019)."""
    import getpass
    import socket

    uid = os.getuid()
    try:
        user = getpass.getuser()
    except Exception:  # pragma: no cover - extreme environments
        user = str(uid)
    try:
        tty = os.ttyname(0)
    except OSError:
        tty = None
    return {
        "uid": uid,
        "euid": os.geteuid(),
        "user": user,
        "tty": tty,
        "pid": os.getpid(),
        "host": socket.gethostname(),
        "sudo_user": os.environ.get("SUDO_USER"),
    }


def entry_hash(prev: str, body: dict[str, Any]) -> str:
    return "sha256:" + sha256_hex(prev + "\n" + canonical(body))


@dataclass
class Problem:
    code: str
    message: str
    txn: str | None = None
    seq: int | None = None

    def __str__(self) -> str:
        where = ""
        if self.txn:
            where = f"[{self.txn}" + (f":{self.seq}]" if self.seq else "]")
        return f"{self.code} {where} {self.message}".strip()


@dataclass
class TxnSummary:
    txn: str
    ts: str
    op: str
    user: str
    result: str
    entries: int
    reason: str = ""


@dataclass
class Audit:
    paths: Paths

    # ---------- read ----------
    def _read_head_file(self) -> str:
        try:
            with open(self.paths.audit_head, encoding="utf-8") as fh:
                return fh.read().strip() or GENESIS
        except FileNotFoundError:
            return GENESIS

    def tail(self) -> str:
        """The chain tail takes the **records** as authoritative: the head file
        is only a cache and may lag after a crash.

        Derived from the last record of the last transaction file, so append's
        prev can never break the chain (t0002 S3: fixed the non-atomic
        "write record then advance head" two-step).
        """
        for name in reversed(self._txn_names()):
            rows = list(iter_jsonl(self.txn_file(name)))
            if rows:
                return str(rows[-1].get("hash") or GENESIS)
        return GENESIS

    def txn_file(self, txn: str) -> str:
        return os.path.join(self.paths.audit_dir, f"{txn}.jsonl")

    def entries(self, txn: str | None = None) -> Iterator[dict[str, Any]]:
        if txn is not None:
            yield from iter_jsonl(self.txn_file(txn))
            return
        for name in self._txn_names():
            yield from iter_jsonl(self.txn_file(name))

    def txns(self) -> list[TxnSummary]:
        out: list[TxnSummary] = []
        for name in self._txn_names():
            rows = list(iter_jsonl(self.txn_file(name)))
            if not rows:
                out.append(TxnSummary(name, "", "", "", "empty", 0))
                continue
            first, last = rows[0], rows[-1]
            result = {
                "commit": "ok",
                "abort": "aborted",
                "begin": "incomplete",
            }.get(str(last.get("phase")), str(last.get("phase")))
            out.append(
                TxnSummary(
                    txn=name,
                    ts=str(first.get("ts", "")),
                    op=str(first.get("op", "")),
                    user=str((first.get("actor") or {}).get("user", "")),
                    result=result,
                    entries=len(rows),
                    reason=str(first.get("reason", "")),
                )
            )
        return out

    def _txn_names(self) -> list[str]:
        try:
            names = [
                n
                for n in os.listdir(self.paths.audit_dir)
                if n.endswith(".jsonl")
            ]
        except FileNotFoundError:
            return []
        return sorted(n[: -len(".jsonl")] for n in names)

    # ---------- write ----------
    def append(
        self,
        txn: str,
        op: str,
        *,
        phase: str = "commit",
        reason: str = "",
        source: Iterable[dict[str, Any]] = (),
        targets: Iterable[dict[str, Any]] = (),
        guard: dict[str, Any] | None = None,
        actor: dict[str, Any] | None = None,
        argv: list[str] | None = None,
        ts: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append one audit record and advance the chain tail. A write failure
        raises (the caller must fail the transaction)."""
        prev = self.tail()
        rows = list(iter_jsonl(self.txn_file(txn)))
        body: dict[str, Any] = {
            "schema": AUDIT_SCHEMA,
            "seq": (int(rows[-1]["seq"]) + 1) if rows else 1,
            "ts": ts or now_iso(),
            "txn": txn,
            "op": op,
            "phase": phase,
            "actor": actor if actor is not None else current_actor(),
            "argv": list(argv) if argv is not None else list(os.sys.argv),
            "reason": reason,
            "source": list(source),
            "targets": list(targets),
            "prev": prev,
        }
        if guard is not None:
            body["guard"] = guard
        if extra:
            body.update(extra)
        body["hash"] = entry_hash(prev, body)

        append_jsonl(self.txn_file(txn), body, mode=0o644)          # record first
        atomic_write_text(self.paths.audit_head, body["hash"], mode=0o644)  # then advance
        return body

    # ---------- verify ----------
    def verify(self, pkgdb_audit_head: str | None = None) -> list[Problem]:
        problems: list[Problem] = []
        if not os.path.isdir(self.paths.audit_dir):
            return [Problem("AUDIT_MISSING", f"audit directory missing: {self.paths.audit_dir}")]

        running = GENESIS
        seen_hashes: set[str] = set()
        for name in self._txn_names():
            rows = list(iter_jsonl(self.txn_file(name)))
            if not rows:
                problems.append(Problem("AUDIT_EMPTY", "audit file is empty", txn=name))
                continue
            expect_seq = 1
            for row in rows:
                seq = row.get("seq")
                if row.get("txn") != name:
                    problems.append(
                        Problem(
                            "AUDIT_TXN_MISMATCH",
                            f"record txn={row.get('txn')!r} does not match the file name",
                            txn=name,
                            seq=seq if isinstance(seq, int) else None,
                        )
                    )
                if seq != expect_seq:
                    problems.append(
                        Problem(
                            "AUDIT_SEQ",
                            f"expected seq {expect_seq}, got {seq!r}",
                            txn=name,
                            seq=seq if isinstance(seq, int) else None,
                        )
                    )
                expect_seq = (seq if isinstance(seq, int) else expect_seq) + 1

                if row.get("prev") != running:
                    if row.get("prev") in seen_hashes:
                        msg = "chain fork: prev points at an earlier record"
                    elif row.get("prev") not in (GENESIS, running):
                        msg = (
                            f"prev={row.get('prev')!r} does not match the previous "
                            f"{running!r} (possibly deleted or reordered)"
                        )
                    else:
                        msg = f"prev={row.get('prev')!r} does not match the previous {running!r}"
                    problems.append(
                        Problem(
                            "AUDIT_CHAIN",
                            msg,
                            txn=name,
                            seq=seq if isinstance(seq, int) else None,
                        )
                    )

                body = {k: v for k, v in row.items() if k != "hash"}
                if row.get("hash") != entry_hash(str(row.get("prev")), body):
                    problems.append(
                        Problem(
                            "AUDIT_HASH",
                            "record content does not match its hash (rewritten)",
                            txn=name,
                            seq=seq if isinstance(seq, int) else None,
                        )
                    )
                running = str(row.get("hash"))
                seen_hashes.add(running)

        head = self._read_head_file()
        if running != head:
            if head == GENESIS or head in seen_hashes:
                # head lags (crash residue): records are authoritative, self-heal
                # the cache into alignment, do not treat it as tampering.
                atomic_write_text(self.paths.audit_head, running, mode=0o644)
            else:
                problems.append(
                    Problem(
                        "AUDIT_HEAD",
                        f"chain tail {running!r} does not match audit/head {head!r} "
                        "(head points at an unknown record; the last transaction "
                        "may have been deleted or tampered with)",
                    )
                )
        if pkgdb_audit_head is not None and pkgdb_audit_head != running:
            problems.append(
                Problem(
                    "AUDIT_ANCHOR",
                    f"pkgdb.audit_head={pkgdb_audit_head!r} does not match the chain tail {running!r}",
                )
            )
        return problems


def find_txn(paths: Paths, wanted: str) -> tuple[str | None, str | None]:
    """Locate a transaction by full id / unique prefix / unique action name."""
    names = Audit(paths)._txn_names()  # noqa: SLF001 - read-only helper within the package
    if wanted in names:
        return wanted, None
    hits = [n for n in names if n.startswith(wanted)]
    if not hits:
        hits = [n for n in names if n.endswith("-" + wanted) or f"-{wanted}-" in n]
    if len(hits) == 1:
        return hits[0], None
    if not hits:
        return None, f"transaction not found: {wanted}"
    return None, "ambiguous transaction id prefix: " + ", ".join(hits)


def txn_ids(paths: Paths) -> set[str]:
    try:
        names = os.listdir(paths.audit_dir)
    except FileNotFoundError:
        return set()
    return {n[: -len(".jsonl")] for n in names if n.endswith(".jsonl")}


def journal_ids(paths: Paths) -> set[str]:
    try:
        names = os.listdir(paths.journal_dir)
    except FileNotFoundError:
        return set()
    return {n[: -len(".jsonl")] for n in names if n.endswith(".jsonl")}


def audit_head_of(paths: Paths) -> str | None:
    try:
        data = load_json(paths.pkgdb)
    except FileNotFoundError:
        return None
    return data.get("audit_head")


def summarize_digest(rows: Iterable[dict[str, Any]]) -> str:
    return digest(list(rows))
