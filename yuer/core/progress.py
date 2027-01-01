"""Minimal stderr progress reporter (no external dependencies).

Two output modes, chosen from the stream's TTY state:

- TTY: one carriage-return line refreshed on every tick (percent bar).
- non-TTY: one counter line every ``step`` items, plus a final line on close,
  so remote exec / pipes show progress without flooding the log.

Progress never touches stdout, so ``--json`` callers simply disable it and
get clean machine-readable output.
"""

from __future__ import annotations

import sys
from typing import TextIO

BAR_WIDTH = 40


class Progress:
    """Report ``n / total`` items as they are processed."""

    def __init__(
        self,
        total: int,
        label: str,
        *,
        enabled: bool = True,
        stream: TextIO | None = None,
        tty: bool | None = None,
        step: int = 200,
    ) -> None:
        self.total = max(0, int(total))
        self.label = label
        self.enabled = bool(enabled) and self.total > 0
        self.stream: TextIO = stream if stream is not None else sys.stderr
        if tty is None:
            tty = bool(hasattr(self.stream, "isatty") and self.stream.isatty())
        self.tty = tty
        self.step = max(1, int(step))
        self.n = 0
        self._last_line = 0

    def tick(self) -> None:
        if not self.enabled or self.n >= self.total:
            return
        self.n += 1
        if self.tty:
            pct = int(self.n * 100 / self.total)
            width = BAR_WIDTH
            filled = int(width * self.n / self.total)
            bar = "#" * filled + "." * (width - filled)
            print(
                f"\r{self.label}: [{bar}] {self.n}/{self.total} ({pct}%)",
                end="",
                file=self.stream,
                flush=True,
            )
        elif self.n - self._last_line >= self.step or self.n == self.total:
            print(f"{self.label}: {self.n}/{self.total}", file=self.stream, flush=True)
            self._last_line = self.n

    def close(self) -> None:
        if not self.enabled:
            return
        if self.tty:
            # The last tick already rendered the final state; just end the line.
            print(file=self.stream, flush=True)
        elif self._last_line < self.n:
            print(f"{self.label}: {self.n}/{self.total}", file=self.stream, flush=True)
            self._last_line = self.n
