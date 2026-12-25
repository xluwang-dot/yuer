"""Pre-pack processing: strip ELF, delete libtool ``.la`` (the LFS 8.84 / 8.85
equivalents).

**Why inside pack instead of one pass after install**

The ledger records ``sha256`` per file. Stripping in a single pass after the
install would desynchronize disk content from the ledger, breaking the ``noop``
decision, D13 (\"was this /etc file modified by the user\"), D14 (\"was this
upgrade orphan modified\"), ``files_digest`` and the audit chain at once. So
stripping belongs to **pre-pack processing**, in the same stage as ``DESTDIR``
staging: **stage -> strip -> pack -> install**.

**Drop ``.dbg`` by default (decision, 2026-12-12)**

Debugging system-layer code is rare, and real debugging is mostly step out,
not step in. ``strip --strip-unneeded`` **keeps ``.dynsym`` / ``.dynstr``**
(required by the dynamic linker at runtime), so ``gdb bt`` still shows function
names and ``nm -D`` still lists exported symbols — only line numbers, local
variables and source correspondence are lost. For full debug info use
``keep_debug=True`` (``--keep-debug``), which follows the book 8.84 trio of
``objcopy --only-keep-debug`` + ``--add-gnu-debuglink``; the ``.dbg`` is
installed next to its binary as part of the package.

**Skip when tools are missing, never fail**

strip / objcopy come from binutils. Packages without ELF (tzdata, pure scripts)
do not need them at all, and the test environment does not guarantee them.
When a tool is absent, skip quietly and note it in the report — never produce a
half-stripped tree.

**Must be idempotent**

With ``keep_debug=True`` repeated packs must not re-extract the debug section
(running ``--only-keep-debug`` on an already-stripped file yields a nearly empty
``.dbg`` that overwrites the first complete one). So the whole file is skipped
as soon as ``<file>.dbg`` exists. The default mode (no ``.dbg``) is inherently
idempotent and needs no extra check.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field

from .core.progress import Progress

ELF_MAGIC = b"\x7fELF"
AR_MAGIC = b"!<arch>\n"
DEBUG_SUFFIX = ".dbg"


@dataclass
class StripReport:
    """Statistics of one pre-pack processing run."""

    elf: int = 0
    dbg: int = 0
    ar: int = 0
    la: int = 0
    unchanged: int = 0
    skipped_done: int = 0
    failed: list[str] = field(default_factory=list)
    note: str = ""

    @property
    def changed(self) -> bool:
        return bool(self.elf or self.ar or self.la or self.dbg)

    def summary(self) -> str:
        if self.note:
            return self.note
        bits = []
        if self.elf:
            bits.append(f"stripped ELF {self.elf}")
        if self.dbg:
            bits.append(f"kept .dbg {self.dbg}")
        if self.ar:
            bits.append(f"stripped .a {self.ar}")
        if self.la:
            bits.append(f"removed .la {self.la}")
        if self.unchanged:
            bits.append(f"already in target state {self.unchanged}")
        if self.skipped_done:
            bits.append(f"skipped (already done) {self.skipped_done}")
        if self.failed:
            bits.append(f"failed {len(self.failed)}")
        return ", ".join(bits) or "nothing to do"


def _magic(path: str, size: int = 8) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read(size)
    except OSError:
        return b""


def iter_regular_files(root: str):
    """Walk regular files, never following symlinks (consistent with
    ``core.tree.inspect``)."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            name for name in dirnames if not os.path.islink(os.path.join(dirpath, name))
        ]
        for name in filenames:
            path = os.path.join(dirpath, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            yield path


def iter_la_entries(root: str):
    """Every ``*.la`` entry: regular files **and** symlinks.

    Libtool also installs compatibility links such as ``libpng.la ->
    libpng16.la``. Deleting only the regular file leaves a dangling link
    behind, which install verification rejects (V4) — so both go.
    """
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            name for name in dirnames if not os.path.islink(os.path.join(dirpath, name))
        ]
        for name in filenames:
            if not name.endswith(".la"):
                continue
            path = os.path.join(dirpath, name)
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            yield path


def _run(argv: list[str]) -> bool:
    try:
        proc = subprocess.run(
            argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
    except OSError:
        return False
    return proc.returncode == 0


def _same_bytes(a: str, b: str, chunk: int = 1 << 20) -> bool:
    try:
        if os.path.getsize(a) != os.path.getsize(b):
            return False
        with open(a, "rb") as fa, open(b, "rb") as fb:
            while True:
                bufa = fa.read(chunk)
                bufb = fb.read(chunk)
                if bufa != bufb:
                    return False
                if not bufa:
                    return True
    except OSError:
        return False


STRIP_FAILED = -1
STRIP_UNCHANGED = 0
STRIP_CHANGED = 1


def _strip(strip_bin: str, path: str) -> int:
    """``strip --strip-unneeded``, **forced deterministic** (idempotent in both
    content and mtime).

    Both layers of determinism are required:

    1. **Content**: ``-D`` (``--enable-deterministic-archives``) pins ``.a``
       member header mtimes to 0. An LFS-built binutils does not enable
       deterministic archives by default; without it every strip stamps member
       mtimes with the current time, so the same ``.a`` keeps producing
       different bytes.
    2. **mtime**: even with identical content ``strip`` rewrites the file and
       refreshes its disk mtime, and ``pack`` writes mtimes into the tar when
       ``SOURCE_DATE_EPOCH`` is unset — so the package bytes differ a second
       time (measured 2026-12-12: two consecutive glibc packs had different
       sha256).

    Approach: strip into a temp file in the same directory, and **if the content
    matches, discard the temp file and keep the original** (mtime untouched);
    only a content change triggers an atomic replace. Repacking an already
    processed tree therefore has zero side effects.

    Older binutils may not accept ``-D``; fall back without it on failure.
    """
    directory = os.path.dirname(path)
    tmp = os.path.join(directory, f".yuer-strip-{os.getpid()}-{os.path.basename(path)}")
    try:
        shutil.copy2(path, tmp)
        if not _run([strip_bin, "-D", "--strip-unneeded", tmp]):
            if not _run([strip_bin, "--strip-unneeded", tmp]):
                return STRIP_FAILED
        if _same_bytes(path, tmp):
            return STRIP_UNCHANGED
        mode = os.stat(path).st_mode
        os.replace(tmp, path)
        os.chmod(path, mode & 0o7777)
        return STRIP_CHANGED
    except OSError:
        return STRIP_FAILED
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _only_keep_debug(objcopy: str, path: str, dbg: str) -> bool:
    """Extract the debug section. Prefer zstd (book 8.84), then zlib, then
    uncompressed."""
    for extra in (
        ["--compress-debug-sections=zstd"],
        ["--compress-debug-sections=zlib"],
        [],
    ):
        if _run([objcopy, *extra, "--only-keep-debug", path, dbg]):
            return True
    return False


def process(
    stage: str,
    *,
    keep_debug: bool = False,
    drop_la: bool = True,
    progress: bool = False,
) -> StripReport:
    """Process the staging tree in place and return statistics. Whole classes
    are skipped when the tools are missing."""
    report = StripReport()
    if not os.path.isdir(stage):
        raise ValueError(f"not a directory: {stage}")

    strip_bin = shutil.which("strip")
    objcopy_bin = shutil.which("objcopy")
    can_strip = bool(strip_bin)

    # Collect candidate files first so the progress total is exact.
    candidates: list[tuple[str, bool]] = []
    for path in iter_regular_files(stage):
        if path.endswith(DEBUG_SUFFIX):
            continue
        magic = _magic(path)
        is_elf = magic.startswith(ELF_MAGIC)
        if is_elf or magic.startswith(AR_MAGIC):
            candidates.append((path, is_elf))

    prog = Progress(len(candidates), "strip", enabled=progress)
    for path, is_elf in candidates:
        prog.tick()
        if not can_strip:
            report.note = "strip not found, skipping ELF/.a processing (set YUER_NO_STRIP=1 to silence)"
            continue

        # Already processed: a sibling .dbg (for ELF) means it is complete,
        # avoiding a second, emptying extraction.
        if is_elf and keep_debug and os.path.exists(path + DEBUG_SUFFIX):
            report.skipped_done += 1
            continue

        if is_elf:
            if keep_debug:
                if not objcopy_bin:
                    report.note = "objcopy not found, skipping ELF processing (.dbg cannot be kept)"
                    continue
                dbg = path + DEBUG_SUFFIX
                if not _only_keep_debug(objcopy_bin, path, dbg):
                    report.failed.append(path)
                    continue
                report.dbg += 1
                if _strip(strip_bin, path) == STRIP_FAILED:
                    report.failed.append(path)
                    continue
                _run([objcopy_bin, f"--add-gnu-debuglink={dbg}", path])
                report.elf += 1
            else:
                status = _strip(strip_bin, path)
                if status == STRIP_FAILED:
                    report.failed.append(path)
                elif status == STRIP_CHANGED:
                    report.elf += 1
                else:
                    report.unchanged += 1
        else:  # ar static library: strip only, no debug section to keep
            status = _strip(strip_bin, path)
            if status == STRIP_FAILED:
                report.failed.append(path)
            elif status == STRIP_CHANGED:
                report.ar += 1
            else:
                report.unchanged += 1

    prog.close()

    if drop_la:
        for path in iter_la_entries(stage):
            try:
                os.unlink(path)
                report.la += 1
            except OSError:
                report.failed.append(path)

    return report


def _main(argv: list[str]) -> int:
    """Manual preview: ``python3 -m yuer.strip <staging dir>``."""
    if len(argv) != 1 or not os.path.isdir(argv[0]):
        print("usage: python3 -m yuer.strip <staging dir>", file=sys.stderr)
        return 2
    report = process(argv[0])
    print(report.summary())
    for path in report.failed[:10]:
        print(f"  ! processing failed: {path}", file=sys.stderr)
    return 1 if report.failed else 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
