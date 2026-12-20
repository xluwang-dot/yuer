"""Single-instance write lock (NFR-003).

Lock file ``<root>/var/lib/yuer/lock``, a pessimistic ``flock``; failing to get
it fails immediately (no queueing) because a package transaction has no "wait
and retry" semantics and blocking would mask concurrency errors.
"""

from __future__ import annotations

import fcntl
import os
from contextlib import contextmanager
from typing import Iterator

from .paths import Paths


class LockBusy(RuntimeError):
    """Another yuer process already holds the write lock."""


@contextmanager
def exclusive(paths: Paths) -> Iterator[None]:
    os.makedirs(paths.lib, exist_ok=True)
    fd = os.open(paths.lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LockBusy(f"write lock held: {paths.lock} (another yuer is writing)") from None
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
