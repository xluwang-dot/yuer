"""Dependency expressions and version comparison (minimal 0.2.0 implementation)."""

from __future__ import annotations

import unittest

from yuer.core import version as v


class CompareTests(unittest.TestCase):
    def test_equal(self) -> None:
        self.assertEqual(v.compare("1.0", "1.0"), 0)
        self.assertEqual(v.compare("2.44", "2.44"), 0)

    def test_numeric_segments(self) -> None:
        self.assertLess(v.compare("1.9", "1.10"), 0)
        self.assertGreater(v.compare("2.44", "2.9"), 0)

    def test_more_segments_is_greater(self) -> None:
        self.assertLess(v.compare("1.0", "1.0.1"), 0)
        self.assertLess(v.compare("5.3", "5.3.0"), 0)  # rpm semantics: 5.3 < 5.3.0
        self.assertGreater(v.compare("1.0a", "1.0"), 0)

    def test_alpha_order(self) -> None:
        self.assertLess(v.compare("1.0alpha", "1.0beta"), 0)

    def test_number_beats_alpha(self) -> None:
        self.assertGreater(v.compare("1.0.1", "1.0.a"), 0)
        self.assertLess(v.compare("1.0.a", "1.0.1"), 0)


class ParseTests(unittest.TestCase):
    def test_plain_name(self) -> None:
        self.assertEqual(v.parse("libnl"), ("libnl", "", ""))

    def test_name_with_dash(self) -> None:
        self.assertEqual(v.parse("util-linux"), ("util-linux", "", ""))
        self.assertEqual(v.parse("util-linux>=2.42"), ("util-linux", ">=", "2.42"))

    def test_all_ops(self) -> None:
        for op in v.OPS:
            self.assertEqual(v.parse(f"glibc{op}2.44"), ("glibc", op, "2.44"))

    def test_empty(self) -> None:
        self.assertEqual(v.parse(""), ("", "", ""))


class SatisfiesTests(unittest.TestCase):
    def test_no_op_always_true(self) -> None:
        self.assertTrue(v.satisfies("anything", "", ""))

    def test_ge(self) -> None:
        self.assertTrue(v.satisfies("2.44", ">=", "2.44"))
        self.assertTrue(v.satisfies("2.45", ">=", "2.44"))
        self.assertFalse(v.satisfies("2.43", ">=", "2.44"))

    def test_lt(self) -> None:
        self.assertTrue(v.satisfies("2.43", "<", "2.44"))
        self.assertFalse(v.satisfies("2.44", "<", "2.44"))

    def test_eq(self) -> None:
        self.assertTrue(v.satisfies("2.44", "==", "2.44"))
        self.assertFalse(v.satisfies("2.44", "==", "2.45"))

    def test_ne(self) -> None:
        self.assertTrue(v.satisfies("2.44", "!=", "2.45"))
        self.assertFalse(v.satisfies("2.44", "!=", "2.44"))


if __name__ == "__main__":
    unittest.main()
