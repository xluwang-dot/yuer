"""``verify`` — setuid/setgid judged by the manifest declaration (t0003).

The old rule ("setuid present -> E") made passwd/su/unix_chkpwd uninstallable;
now a declared suid/sgid passes and only an undeclared one counts as tampering.
"""

from __future__ import annotations

import os
import stat
import tempfile
import unittest

from yuer.core.jsonio import sha256_file
from yuer.core.paths import Paths
from yuer.verify import E, _check_files


class SetuidVerifyTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.paths = Paths(self._tmp.name)
        self.rel = "usr/bin/unix_chkpwd"
        full = os.path.join(self.paths.root, self.rel)
        os.makedirs(os.path.dirname(full))
        with open(full, "wb") as fh:
            fh.write(b"#!/bin/sh\n")
        os.chmod(full, 0o4755)

    def _row(self, **extra):
        full = os.path.join(self.paths.root, self.rel)
        row = {
            "path": self.rel,
            "sha256": sha256_file(full),
            "mode": "4755",
            "owner": "0",
            "group": "0",
            "size": str(os.path.getsize(full)),
        }
        row.update(extra)
        return row

    def _v8(self, row) -> list:
        findings = _check_files(self.paths, [row], {}, None)
        return [f for f in findings if f.code == "V8"]

    def test_declared_suid_allowed(self) -> None:
        self.assertEqual(self._v8(self._row(suid=True)), [])

    def test_undeclared_suid_rejected(self) -> None:
        found = self._v8(self._row())
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].level, E)

    def test_setgid_requires_own_declaration(self) -> None:
        full = os.path.join(self.paths.root, self.rel)
        os.chmod(full, 0o2755)  # setgid only
        row = self._row(suid=False, sgid=False)
        row["mode"] = "2755"
        found = self._v8(row)
        self.assertEqual(len(found), 1)
        self.assertIn("setgid", found[0].detail)
        row["sgid"] = True
        self.assertEqual(self._v8(row), [])


if __name__ == "__main__":
    unittest.main()

class GeneratedTargetVerifyTest(unittest.TestCase):
    """A symlink pointing at a runtime-generated file (/etc/machine-id etc.) must not be flagged V4.

    After install D-Bus creates ``/var/lib/dbus/machine-id -> ../../../etc/machine-id``;
    machine-id is generated on the real machine by ``systemd-machine-id-setup`` and belongs to no package.
    """

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.paths = Paths(self._tmp.name)

    def _v4(self, rel: str, target: str) -> list:
        full = os.path.join(self.paths.root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        os.symlink(target, full)
        row = {
            "path": rel,
            "sha256": "",
            "mode": "777",
            "owner": "0",
            "group": "0",
            "size": "0",
        }
        findings = _check_files(self.paths, [row], {rel: target}, None)
        return [f for f in findings if f.code == "V4"]

    def test_machine_id_target_allowed(self) -> None:
        self.assertEqual(
            self._v4("var/lib/dbus/machine-id", "../../../etc/machine-id"), []
        )

    def test_other_missing_target_still_rejected(self) -> None:
        found = self._v4("var/lib/dbus/other", "../../../etc/nonexistent")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].level, E)
