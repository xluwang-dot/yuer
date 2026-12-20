"""Journal semantics tests (FR-020): write-ahead order, pending detection, plan merging."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from yuer.core.jsonio import atomic_write_text, iter_jsonl
from yuer.core.journal import Journal
from yuer.core.paths import Paths


class JournalTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.paths = Paths(self._tmp.name)
        os.makedirs(self.paths.journal_dir, mode=0o700)
        self.journal = Journal(self.paths)
        self.txn = "20261115-120000-add-demo"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_intent_done_roundtrip(self) -> None:
        first = self.journal.intent(
            self.txn, "create", "opt/sw/lib64/libdemo.so.1", pkg="demo-1.0", mode="0644"
        )
        self.assertEqual(first["seq"], 1)
        self.assertEqual(first["op"], "intent")
        self.assertEqual(self.journal.pending(self.txn), [first])

        self.journal.done(self.txn, first["seq"], "sha256:abc")
        self.assertEqual(self.journal.pending(self.txn), [])

        plan = self.journal.plan(self.txn)
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0]["_state"], "done")
        self.assertEqual(plan[0]["sha256"], "sha256:abc")

    def test_intent_without_done_is_pending(self) -> None:
        a = self.journal.intent(self.txn, "create", "opt/sw/a")
        b = self.journal.intent(self.txn, "replace", "etc/demo.conf", backup="backup/x")
        self.journal.done(self.txn, a["seq"], "sha256:aaa")

        pending = self.journal.pending(self.txn)
        self.assertEqual([row["seq"] for row in pending], [b["seq"]])
        self.assertEqual(pending[0]["act"], "replace")
        self.assertEqual(pending[0]["backup"], "backup/x")

    def test_undone_marked(self) -> None:
        a = self.journal.intent(self.txn, "create", "opt/sw/a")
        self.journal.undone(self.txn, a["seq"], "abort")
        self.assertEqual(self.journal.pending(self.txn), [])
        self.assertEqual(self.journal.plan(self.txn)[0]["_state"], "undone")

    @staticmethod
    def _read(path: str, binary: bool) -> bytes | str:
        if binary:
            with open(path, "rb") as fh:
                return fh.read()
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def test_reject_unknown_act(self) -> None:
        with self.assertRaises(ValueError):
            self.journal.intent(self.txn, "explode", "opt/sw/x")

    def test_records_are_append_only_and_fsynced_lines(self) -> None:
        self.journal.intent(self.txn, "create", "opt/sw/a")
        self.journal.intent(self.txn, "keep", "usr/lib/x", reason="unowned_skip")
        rows = list(iter_jsonl(self.journal.file(self.txn)))
        self.assertEqual([r["seq"] for r in rows], [1, 2])

        # appending a third record must not rewrite the first two
        before = self._read(self.journal.file(self.txn), True)
        self.journal.intent(self.txn, "delete", "opt/sw/b")
        after = self._read(self.journal.file(self.txn), True)
        self.assertTrue(after.startswith(before))

    def test_many_appends_increment_seq(self) -> None:
        seqs = [
            self.journal.intent(self.txn, "create", f"opt/sw/f{i}")["seq"]
            for i in range(200)
        ]
        self.assertEqual(seqs, list(range(1, 201)))
        rows = list(iter_jsonl(self.journal.file(self.txn)))
        self.assertEqual([r["seq"] for r in rows], list(range(1, 201)))

    def test_last_seq_is_read_once_per_txn(self) -> None:
        calls: list[str] = []
        original = self.journal._last_seq

        def counted(txn: str) -> int:
            calls.append(txn)
            return original(txn)

        self.journal._last_seq = counted  # type: ignore[method-assign]
        for i in range(50):
            self.journal.intent(self.txn, "create", f"opt/sw/f{i}")
        self.assertEqual(len(calls), 1)

    def test_new_instance_continues_seq(self) -> None:
        first = self.journal.intent(self.txn, "create", "opt/sw/a")
        self.journal.done(self.txn, first["seq"], None)
        other = Journal(self.paths)
        second = other.intent(self.txn, "create", "opt/sw/b")
        self.assertEqual(second["seq"], 3)

    def test_verify_path_reports_mismatch(self) -> None:
        target = os.path.join(self.paths.root, "opt/sw/a")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        atomic_write_text(target, "hello", mode=0o644)
        row = self.journal.intent(self.txn, "create", "opt/sw/a")
        self.journal.done(self.txn, row["seq"], "sha256:deadbeef")

        problems = self.journal.verify_path(self.txn)
        self.assertEqual(len(problems), 1)
        self.assertIn("opt/sw/a", problems[0])

    def test_jsonl_is_canonical(self) -> None:
        self.journal.intent(self.txn, "create", "opt/sw/a", pkg="demo")
        line = self._read(self.journal.file(self.txn), False).strip()
        self.assertEqual(line, json.dumps(json.loads(line), sort_keys=True,
                                          separators=(",", ":"), ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
