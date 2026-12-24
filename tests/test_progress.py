"""Progress reporter: TTY bar, non-TTY counter lines, stdout untouched."""

from __future__ import annotations

import io
import unittest

from yuer.core.progress import Progress


class ProgressTests(unittest.TestCase):
    def test_disabled_is_silent(self) -> None:
        out = io.StringIO()
        p = Progress(10, "install", enabled=False, stream=out, tty=False)
        for _ in range(10):
            p.tick()
        p.close()
        self.assertEqual(out.getvalue(), "")

    def test_zero_total_is_silent(self) -> None:
        out = io.StringIO()
        p = Progress(0, "strip", stream=out, tty=True)
        p.tick()
        p.close()
        self.assertEqual(out.getvalue(), "")

    def test_non_tty_emits_periodic_lines_and_final_line(self) -> None:
        err = io.StringIO()
        p = Progress(5, "install", stream=err, tty=False, step=2)
        for _ in range(5):
            p.tick()
        p.close()
        self.assertEqual(
            err.getvalue(),
            "install: 2/5\ninstall: 4/5\ninstall: 5/5\n",
        )

    def test_tty_emits_carriage_return_bar_and_final_newline(self) -> None:
        err = io.StringIO()
        p = Progress(4, "pack", stream=err, tty=True)
        for _ in range(4):
            p.tick()
        p.close()
        text = err.getvalue()
        self.assertEqual(text.count("\r"), 4)
        self.assertTrue(text.endswith("(100%)\n"))
        self.assertIn("pack: [####################]", text)

    def test_tick_beyond_total_is_ignored(self) -> None:
        err = io.StringIO()
        p = Progress(2, "strip", stream=err, tty=False, step=10)
        for _ in range(6):
            p.tick()
        p.close()
        self.assertEqual(p.n, 2)
        self.assertEqual(err.getvalue(), "strip: 2/2\n")


if __name__ == "__main__":
    unittest.main()
