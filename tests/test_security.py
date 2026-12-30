"""Security primitive tests: stage tree whitelist / asset snapshots."""

from __future__ import annotations

import os
import stat
import tempfile
import unittest

from yuer.core import snapshot
from yuer.core.jsonio import atomic_write_text, sha256_file
from yuer.core.paths import Paths
from yuer.core.tree import TreeSecurityError, digest, inspect


class TempRoot(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.paths = Paths(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def stage(self, name: str = "stage") -> str:
        root = os.path.join(self.root, name)
        os.makedirs(root, exist_ok=True)
        return root

    def write(self, root: str, rel: str, data: bytes = b"x", mode: int = 0o644) -> str:
        full = os.path.join(root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(data)
        os.chmod(full, mode)
        return full


class TreeTests(TempRoot):
    def test_inspect_records_paths_modes_and_digests(self) -> None:
        stage = self.stage()
        self.write(stage, "usr/bin/demo", b"#!/bin/sh\n", mode=0o755)
        self.write(stage, "usr/lib/liba.so.1", b"lib")
        os.symlink("liba.so.1", os.path.join(stage, "usr/lib/liba.so"))

        members = inspect(stage)
        by_path = {item.path: item for item in members}
        self.assertEqual(
            sorted(by_path), ["usr", "usr/bin", "usr/bin/demo", "usr/lib",
                              "usr/lib/liba.so", "usr/lib/liba.so.1"]
        )
        demo = by_path["usr/bin/demo"]
        self.assertEqual(demo.kind, "file")
        self.assertEqual(demo.mode, 0o755)
        self.assertTrue(demo.executable)
        self.assertEqual(
            demo.sha256, sha256_file(os.path.join(stage, "usr/bin/demo"))
        )
        link = by_path["usr/lib/liba.so"]
        self.assertEqual(link.kind, "symlink")
        self.assertEqual(link.linkname, "liba.so.1")
        self.assertIsNone(link.sha256)
        self.assertEqual(by_path["usr/lib"].kind, "dir")

    def test_absolute_symlink_rejected(self) -> None:
        stage = self.stage()
        os.makedirs(os.path.join(stage, "usr/lib"))
        os.symlink("/etc/passwd", os.path.join(stage, "usr/lib/evil"))
        with self.assertRaises(TreeSecurityError):
            inspect(stage)

    def test_symlink_escape_rejected(self) -> None:
        stage = self.stage()
        os.makedirs(os.path.join(stage, "usr/lib"))
        os.symlink("../../../etc/passwd", os.path.join(stage, "usr/lib/evil"))
        with self.assertRaises(TreeSecurityError):
            inspect(stage)

    def test_nested_escape_rejected(self) -> None:
        stage = self.stage()
        self.write(stage, "usr/bin/tool", b"x", mode=0o755)
        os.symlink("../../../etc/passwd", os.path.join(stage, "usr/bin/evil"))
        with self.assertRaises(TreeSecurityError):
            inspect(stage)

    def test_fifo_rejected(self) -> None:
        stage = self.stage()
        os.makedirs(os.path.join(stage, "usr/lib"))
        os.mkfifo(os.path.join(stage, "usr/lib/x"))
        with self.assertRaises(TreeSecurityError):
            inspect(stage)

    def test_setuid_and_setgid_recorded_not_stripped(self) -> None:
        """t0003: instead of stripping, permission bits are kept and the suid/sgid declarations recorded.

        The original design treated stage as untrusted input ("built by an ordinary user, read by root") and
        stripped unconditionally; in LFS/chunos root builds inside a chroot and root installs, so there is no cross-privilege
        boundary and stripping would break passwd/su/unix_chkpwd. Now the bits are kept and recorded, restored at
        install from the record, and an undeclared setuid is judged tampering by verify.
        """
        stage = self.stage()
        self.write(stage, "usr/bin/su", b"x", mode=0o6755)
        members = inspect(stage)
        member = [m for m in members if m.path == "usr/bin/su"][0]
        self.assertEqual(member.mode, 0o6755)
        self.assertTrue(member.suid)
        self.assertTrue(member.sgid)
        # the file inside stage itself is not modified
        self.assertEqual(
            stat.S_IMODE(os.stat(os.path.join(stage, "usr/bin/su")).st_mode), 0o6755
        )

    def test_plain_file_has_no_suid_flags(self) -> None:
        stage = self.stage()
        self.write(stage, "usr/bin/plain", b"x", mode=0o755)
        member = [m for m in inspect(stage) if m.path == "usr/bin/plain"][0]
        self.assertEqual(member.mode, 0o755)
        self.assertFalse(member.suid)
        self.assertFalse(member.sgid)

    def test_top_level_outside_whitelist_rejected(self) -> None:
        stage = self.stage()
        self.write(stage, "srv/x", b"x")
        with self.assertRaises(TreeSecurityError):
            inspect(stage)

    def test_opt_top_level_allowed(self) -> None:
        """FHS /opt holds add-on packages such as /opt/rustc-<ver>."""
        stage = self.stage()
        self.write(stage, "opt/rustc-1.90/bin/rustc", b"x", mode=0o755)
        os.makedirs(os.path.join(stage, "usr/bin"), exist_ok=True)
        os.symlink("../../opt/rustc-1.90/bin/rustc",
                   os.path.join(stage, "usr/bin/rustc"))
        paths = [item.path for item in inspect(stage)]
        self.assertIn("opt", paths)
        self.assertIn("opt/rustc-1.90/bin/rustc", paths)
        self.assertIn("usr/bin/rustc", paths)

    def test_not_a_directory(self) -> None:
        target = os.path.join(self.root, "file")
        atomic_write_text(target, "x")
        with self.assertRaises(TreeSecurityError):
            inspect(target)

    def test_digest_tracks_content(self) -> None:
        stage = self.stage()
        path = self.write(stage, "usr/bin/demo", b"one", mode=0o755)
        first = digest(inspect(stage))
        self.write(stage, "usr/bin/demo", b"two", mode=0o755)
        second = digest(inspect(stage))
        self.assertNotEqual(first, second)
        self.assertTrue(first.startswith("sha256:"))
        self.assertTrue(os.path.isfile(path))


class SnapshotTests(TempRoot):
    def setUp(self) -> None:
        super().setUp()
        os.makedirs(os.path.join(self.root, "etc/ld.so.conf.d"), exist_ok=True)
        os.makedirs(os.path.join(self.root, "usr/bin"), exist_ok=True)
        atomic_write_text(os.path.join(self.root, "etc/ld.so.conf"),
                          "include /etc/ld.so.conf.d/*.conf\n")
        atomic_write_text(os.path.join(self.root, "usr/bin/tool"), "v1", mode=0o755)

    def test_diff_detects_changes(self) -> None:
        before = snapshot.take(self.paths)
        atomic_write_text(os.path.join(self.root, "usr/bin/tool"), "v2-longer", mode=0o755)
        atomic_write_text(os.path.join(self.root, "etc/ld.so.conf.d/vendor.conf"),
                          "/opt/vendor/lib64\n")
        with open(os.path.join(self.root, "etc/ld.so.cache"), "wb") as fh:
            fh.write(b"/opt/vendor")
        after = snapshot.take(self.paths)

        text = "\n".join(snapshot.diff(before, after))
        self.assertIn("/usr/bin/tool: metadata changed", text)
        self.assertIn("etc/ld.so.conf.d/vendor.conf: added", text)
        self.assertIn("ld.so.cache", text)

    def test_uncovered_filters_journal(self) -> None:
        changes = [
            "/usr/bin/tool: metadata changed",
            "/usr/bin/other: added",
            "etc/ld.so.conf.d/vendor.conf: added",
        ]
        left = snapshot.uncovered(changes, {"usr/bin/tool"})
        self.assertEqual(left, ["/usr/bin/other: added", "etc/ld.so.conf.d/vendor.conf: added"])

        left = snapshot.uncovered(changes, {"usr/bin/tool", "usr/bin/other",
                                            "etc/ld.so.conf.d/vendor.conf"})
        self.assertEqual(left, [])

    def test_save_and_load(self) -> None:
        snap = snapshot.take(self.paths)
        snapshot.save(self.paths, "20261115-120000-install-demo", snap)
        loaded = snapshot.load(self.paths, "20261115-120000-install-demo")
        self.assertEqual(loaded, snap)
        self.assertIsNone(snapshot.load(self.paths, "nope"))


if __name__ == "__main__":
    unittest.main()
