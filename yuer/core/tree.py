"""Landing whitelist for the stage directory tree (t0002: replaces ``tarsec``).

Trust boundary: ``stage/`` is built by an ordinary user and read by ``install``
as root. **Every path and type inside it is untrusted.** This module only
validates and records a content digest for each regular file; after the install
layer copies, it compares against that digest to block "swapped after
validation" (TOCTOU).

Rules aligned with the old ``tarsec.inspect``:

- reject absolute paths, ``..`` components, empty names, NUL;
- reject device files, FIFOs, sockets;
- symlinks: reject absolute targets; after resolution they must stay inside
  stage;
- setuid/setgid bits are **kept and recorded** (t0003). The original design
  treated stage as untrusted input ("built by an ordinary user, read by root")
  and stripped them unconditionally; but in LFS/chunos the real scenario is
  root building inside a chroot and root installing — **there is no cross
  privilege boundary**, and stripping would break standard setuid programs like
  passwd/su/unix_chkpwd. Instead: keep the bits, record ``suid``/``sgid`` in the
  manifest, restore them from that record at install, and treat a setuid bit
  present on disk without a declaration as tampering (verify reports E).
- the top-level directory must be in :data:`ALLOWED_TOP`;
- the same path appearing twice is rejected.

Difference from tar: a directory tree cannot distinguish hard links from
regular files, so everything is **copied as an independent file** and there is
no hard-link target back-referencing; this only makes validation stricter, never
looser.
"""

from __future__ import annotations

import os
import posixpath
import stat
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .progress import Progress
from typing import Iterable

from .jsonio import sha256_file, sha256_hex

# FHS reserves /opt for add-on packages (rustc-<ver>, vendor apps such as
# wechat/wps); packages may land their tree under opt/<name>.
ALLOWED_TOP = ("usr", "etc", "var", "lib", "lib64", "bin", "sbin", "opt")


class TreeSecurityError(ValueError):
    """The stage tree violates the landing whitelist."""


@dataclass(frozen=True)
class Member:
    """One entry to land (``path`` is stage-relative)."""

    path: str
    kind: str                  # file | dir | symlink
    mode: int                  # full permission bits (setuid/setgid kept since t0003)
    size: int
    linkname: str | None = None
    sha256: str | None = None  # content digest of a regular file; None for dir/symlink
    source: str | None = None  # absolute path inside the stage
    suid: bool = False         # has the setuid bit (recorded in manifest, restored at install)
    sgid: bool = False         # has the setgid bit

    @property
    def executable(self) -> bool:
        return bool(self.mode & 0o111)


def _inside(root_real: str, path: str) -> bool:
    real = os.path.realpath(path)
    return real == root_real or real.startswith(root_real + os.sep)


def _rel_path(root: str, full: str) -> str:
    rel = os.path.relpath(full, root).replace(os.sep, "/")
    if not rel or rel == "." or rel.startswith("../") or rel == "..":
        raise TreeSecurityError(f"path escapes the tree: {full}")
    if any(part in ("", ".", "..") for part in rel.split("/")):
        raise TreeSecurityError(f"illegal path: {rel}")
    if rel.startswith("/") or "\x00" in rel:
        raise TreeSecurityError(f"illegal path: {rel!r}")
    return rel


def _check_symlink(rel: str, full: str, root_real: str) -> str:
    link = os.readlink(full)
    if not link or "\x00" in link:
        raise TreeSecurityError(f"empty symlink target: {rel}")
    if link.startswith("/"):
        raise TreeSecurityError(f"symlink points to an absolute path: {rel} -> {link}")
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(rel), link))
    if resolved in ("", ".", "..") or resolved.startswith("../"):
        raise TreeSecurityError(f"symlink escapes the tree: {rel} -> {link}")
    if not _inside(root_real, os.path.join(root_real, resolved)):
        raise TreeSecurityError(f"symlink escapes the stage: {rel} -> {link}")
    return link


def inspect(
    root: str,
    *,
    hashes: bool = True,
    skip: Iterable[str] = (),
    progress: Progress | None = None,
) -> list[Member]:
    """Validate the whole tree; any illegal entry raises
    :class:`TreeSecurityError`.

    ``hashes=False`` validates only (the build side needs just the path list and
    saves one full read of the disk). ``skip`` is a set of relative paths (only
    for fixed files the caller **has already validated itself**, e.g. pack's
    root-level optional member ``ext.json``); those entries are neither
    validated nor returned.
    """
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise TreeSecurityError(f"not a directory: {root}")
    root_real = os.path.realpath(root)
    skipped = frozenset(skip)

    out: list[Member] = []
    seen: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for name in dirnames + filenames:
            full = os.path.join(dirpath, name)
            rel = _rel_path(root, full)
            if rel in skipped:
                continue
            if progress is not None:
                progress.tick()
            if rel in seen:
                raise TreeSecurityError(f"duplicate path: {rel}")
            seen.add(rel)
            top = rel.split("/")[0]
            if top not in ALLOWED_TOP:
                raise TreeSecurityError(
                    f"top-level directory not allowed: {rel} (allowed: {' '.join(ALLOWED_TOP)})"
                )

            st = os.lstat(full)
            mode = stat.S_IMODE(st.st_mode)
            suid = bool(mode & stat.S_ISUID)
            sgid = bool(mode & stat.S_ISGID)
            if stat.S_ISLNK(st.st_mode):
                link = _check_symlink(rel, full, root_real)
                out.append(Member(rel, "symlink", mode, 0, link, None, full))
                continue
            if stat.S_ISDIR(st.st_mode):
                out.append(Member(rel, "dir", mode, 0, None, None, full))
                continue
            if not stat.S_ISREG(st.st_mode):
                raise TreeSecurityError(f"device/FIFO/socket: {rel}")

            out.append(
                Member(
                    rel, "file", mode, int(st.st_size), None,
                    sha256_file(full) if hashes else None, full,
                    suid=suid, sgid=sgid,
                )
            )
    out.sort(key=lambda item: item.path)
    return out


def digest(members: list[Member]) -> str:
    """Digest of the whole tree: ``path\\0content digest`` sorted, then sha256."""
    text = "".join(
        f"{item.path}\x00{item.sha256 or '-'}\n" for item in members
    )
    return "sha256:" + sha256_hex(text)
