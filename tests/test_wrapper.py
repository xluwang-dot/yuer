"""``scripts/yuer`` launcher: runs from any directory and via a symlink into PATH."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WRAPPER = os.path.join(REPO, "scripts", "yuer")


class WrapperTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def _run(self, command: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(
            command, cwd=self.tmp, capture_output=True, text=True, check=False
        )

    def test_runs_from_any_directory(self) -> None:
        result = self._run([WRAPPER, "--help"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("yuer", result.stdout)

    def test_symlink_in_path(self) -> None:
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        link = os.path.join(bindir, "yuer")
        os.symlink(WRAPPER, link)
        result = self._run([link, "--help"])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_copy_reports_repo_hint(self) -> None:
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        copied = os.path.join(bindir, "yuer")
        shutil.copy2(WRAPPER, copied)
        result = self._run([copied, "--help"])
        self.assertEqual(result.returncode, 5)
        self.assertIn("YUER_REPO", result.stderr)

    def test_copy_with_yuer_repo_env(self) -> None:
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        copied = os.path.join(bindir, "yuer")
        shutil.copy2(WRAPPER, copied)
        env = dict(os.environ, YUER_REPO=REPO)
        result = subprocess.run(
            [copied, "--help"], cwd=self.tmp, capture_output=True,
            text=True, check=False, env=env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
