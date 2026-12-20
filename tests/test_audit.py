"""``core.audit`` — chain-tail atomicity (t0002 S3).

Records are authoritative; the head file is only a derived cache: a lag after a crash must self-heal;
but a "last transaction deleted" must still report E and must never hide behind that self-heal.
"""

from __future__ import annotations

import os
import tempfile
import unittest

from yuer.core.audit import GENESIS, Audit
from yuer.core.jsonio import atomic_write_text
from yuer.core.paths import Paths


class AuditAtomicityTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.paths = Paths(self._tmp.name)
        os.makedirs(self.paths.lib, exist_ok=True)
        self.audit = Audit(self.paths)

    def test_tail_derives_from_records_not_head_file(self) -> None:
        e1 = self.audit.append("20261212-000001-install-a", "install", phase="commit")
        # simulate a crash: record written, head not advanced
        atomic_write_text(self.paths.audit_head, GENESIS, mode=0o644)
        self.assertEqual(self.audit.tail(), e1["hash"])

    def test_append_after_crash_keeps_chain(self) -> None:
        e1 = self.audit.append("20261212-000001-install-a", "install", phase="commit")
        atomic_write_text(self.paths.audit_head, GENESIS, mode=0o644)
        e2 = self.audit.append("20261212-000002-install-b", "install", phase="commit")
        self.assertEqual(e2["prev"], e1["hash"])
        self.assertFalse(any(p.code == "AUDIT_CHAIN" for p in self.audit.verify()))

    def test_verify_heals_lagging_head(self) -> None:
        e1 = self.audit.append("20261212-000001-install-a", "install", phase="commit")
        atomic_write_text(self.paths.audit_head, GENESIS, mode=0o644)
        problems = self.audit.verify()
        self.assertFalse(any(p.code == "AUDIT_HEAD" for p in problems))
        self.assertEqual(self.audit._read_head_file(), e1["hash"])

    def test_verify_detects_deleted_last_txn(self) -> None:
        self.audit.append("20261212-000001-install-a", "install", phase="commit")
        e2 = self.audit.append("20261212-000002-install-b", "install", phase="commit")
        os.unlink(self.audit.txn_file("20261212-000002-install-b"))
        problems = self.audit.verify()
        self.assertTrue(any(p.code == "AUDIT_HEAD" for p in problems))
        # tampering detected: must not hide behind self-heal; head stays as-is
        self.assertEqual(self.audit._read_head_file(), e2["hash"])


if __name__ == "__main__":
    unittest.main()