"""Error types -> exit-code mapping (t0027-S1 / formerly t0007)."""

from __future__ import annotations

import unittest

from yuer.core.errors import (
    ConflictError,
    InstallError,
    NotInstalled,
    NotReady,
    SourceError,
    TreeSecurityError,
    UsageError,
    VerifyFailed,
    YuerError,
    exit_code,
)


class CodesTest(unittest.TestCase):
    def test_table(self) -> None:
        self.assertEqual(UsageError.code, 2)
        self.assertEqual(ConflictError.code, 3)
        self.assertEqual(SourceError.code, 4)
        self.assertEqual(NotReady.code, 5)
        self.assertEqual(VerifyFailed.code, 6)
        self.assertEqual(NotInstalled.code, 0)
        # t0009-S3: install failures all map to 4 (aligned with the doc table)
        self.assertEqual(InstallError.code, 4)

    def test_inheritance(self) -> None:
        for cls in (
            UsageError, ConflictError, SourceError, InstallError,
            NotReady, VerifyFailed, NotInstalled, TreeSecurityError,
        ):
            self.assertTrue(issubclass(cls, YuerError), cls)

    def test_tree_security_maps_to_usage(self) -> None:
        self.assertEqual(TreeSecurityError.code, 2)
        self.assertEqual(exit_code(TreeSecurityError("escape")), 2)

    def test_exit_code_of_instance(self) -> None:
        self.assertEqual(exit_code(ConflictError("owned")), 3)
        self.assertEqual(exit_code(NotInstalled("not installed")), 0)

    def test_exit_code_unknown_is_one(self) -> None:
        self.assertEqual(exit_code(ValueError("x")), 1)
        self.assertEqual(exit_code(OSError("x")), 1)


if __name__ == "__main__":
    unittest.main()
