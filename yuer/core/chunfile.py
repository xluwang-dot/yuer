"""``.chun`` file container: an 8-byte magic plus an xz-compressed tar stream.

File layout (frozen in t0004 section 1.2)::

    b"CHUNPKG\\x00"  ||  xz(tar( manifest.json, data/... ))

- A file without the magic is rejected outright (no compatibility reader);
- Readers use :func:`open_archive`: after validating the magic it wraps "the
  byte stream starting at offset 8" into an :class:`io.RawIOBase` that appears
  to start at 0, then hands it to ``lzma.LZMAFile`` so tar's random ``seek``
  still works (constructing LZMAFile directly over an already-offset FileIO
  reads the wrong start when ``extractfile().read()`` backtracks);
- Writers use :func:`create_archive`: write the magic first, then attach
  tarfile's xz stream to the same handle.
"""

from __future__ import annotations

import io
import lzma
import os
import tarfile
from contextlib import contextmanager
from typing import TYPE_CHECKING, Iterator

if TYPE_CHECKING:
    from .progress import Progress

# 8 bytes: 7 ASCII + NUL.
MAGIC = b"CHUNPKG\x00"


class NotChunError(ValueError):
    """The file is not a .chun (missing magic or a corrupt xz stream)."""


class _OffsetFile(io.RawIOBase):
    """A file starting at ``start`` that presents itself as starting at 0
    (seek/tell work)."""

    def __init__(self, handle, start: int, progress: Progress | None = None) -> None:
        super().__init__()
        self._handle = handle
        self._start = start
        self._progress = progress
        self._acc = 0
        handle.seek(start)

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:  # type: ignore[override]
        n = self._handle.readinto(buffer)
        if n and self._progress is not None:
            # One tick per MiB of compressed stream consumed.
            self._acc += n
            while self._acc >= (1 << 20):
                self._acc -= 1 << 20
                self._progress.tick()
        return n

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            return self._handle.seek(self._start + offset) - self._start
        if whence == io.SEEK_CUR:
            return self._handle.seek(offset, io.SEEK_CUR) - self._start
        return self._handle.seek(offset, io.SEEK_END) - self._start

    def tell(self) -> int:
        return self._handle.tell() - self._start


def has_magic(path: str) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


@contextmanager
def open_archive(path: str, *, progress: Progress | None = None) -> Iterator[tarfile.TarFile]:
    """Validate the magic, then open the tar (random access). No magic ->
    :class:`NotChunError`. ``progress``, if given, ticks once per MiB of
    compressed stream consumed."""
    handle = open(path, "rb")
    try:
        head = handle.read(len(MAGIC))
        if head != MAGIC:
            raise NotChunError(
                f"not a valid .chun (missing {MAGIC!r} header): {path}"
            )
        stream = lzma.LZMAFile(_OffsetFile(handle, len(MAGIC), progress), "r")
        archive = tarfile.open(fileobj=stream, mode="r:")
    except BaseException:
        handle.close()
        raise
    try:
        yield archive
    finally:
        archive.close()
        stream.close()
        handle.close()


@contextmanager
def create_archive(path: str) -> Iterator[tarfile.TarFile]:
    """Writer side: write the magic first, then the xz tar stream on the same
    handle."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(MAGIC)
        with tarfile.open(
            fileobj=handle, mode="w:xz", format=tarfile.PAX_FORMAT
        ) as archive:
            yield archive
