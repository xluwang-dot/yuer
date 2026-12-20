"""``core.lock`` — single-instance write lock (coverage added after t0002 wiring)."""

from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest

from yuer.core.lock import LockBusy, exclusive
from yuer.core.paths import Paths


class LockTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.paths = Paths(self._tmp.name)
        os.makedirs(self.paths.lib, exist_ok=True)

    def test_reentrant_after_release(self) -> None:
        with exclusive(self.paths):
            pass
        with exclusive(self.paths):
            pass  # after release the lock can be taken again

    def test_second_holder_busy(self) -> None:
        held = threading.Event()
        release = threading.Event()

        def holder() -> None:
            with exclusive(self.paths):
                held.set()
                release.wait(timeout=5)

        t = threading.Thread(target=holder)
        t.start()
        try:
            self.assertTrue(held.wait(timeout=5))
            with self.assertRaises(LockBusy):
                with exclusive(self.paths):
                    pass
        finally:
            release.set()
            t.join(timeout=5)

    def test_lock_file_created(self) -> None:
        with exclusive(self.paths):
            self.assertTrue(os.path.exists(self.paths.lock))


if __name__ == "__main__":
    unittest.main()