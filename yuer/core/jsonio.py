"""JSON / JSONL reading and atomic writes (NFR-002).

Conventions:
- Canonical JSON: ``sort_keys=True``, compact separators, ``ensure_ascii=False``.
  The audit hash depends on this canonical form; any change rewrites history
  hashes, so **do not touch it**.
- Atomic write: temp file in the same directory -> fsync -> ``os.replace`` ->
  fsync the directory.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
import tempfile
from typing import Any, Iterator


def canonical(obj: Any) -> str:
    """Canonical JSON string (the sole basis of the audit hash)."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def digest(obj: Any) -> str:
    """Prefixed digest; this form is used everywhere a digest goes into JSON."""
    return "sha256:" + sha256_hex(canonical(obj))


def _fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_bytes(path: str, data: bytes, mode: int = 0o600) -> None:
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        _fsync_dir(directory)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def atomic_write_text(path: str, text: str, mode: int = 0o600) -> None:
    atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


def atomic_write_json(path: str, obj: Any, mode: int = 0o600) -> None:
    # Human-readable files use indentation; audit files use canonical() — each
    # caller decides.
    text = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    atomic_write_text(path, text, mode=mode)


def atomic_copy(src: str, dst: str, mode: int | None = None) -> None:
    """Copy byte by byte and land atomically (used by backup/restore, keeping
    the source file's permissions)."""
    directory = os.path.dirname(dst) or "."
    os.makedirs(directory, exist_ok=True)
    with open(src, "rb") as inp:
        fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
        try:
            with os.fdopen(fd, "wb") as out:
                for block in iter(lambda: inp.read(1 << 20), b""):
                    out.write(block)
                out.flush()
                os.fsync(out.fileno())
            want = mode if mode is not None else stat.S_IMODE(os.stat(src).st_mode)
            os.chmod(tmp, want)
            os.replace(tmp, dst)
            _fsync_dir(directory)
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise


def load_json(path: str, default: Any = None) -> Any:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        if default is not None:
            return default
        raise


def append_jsonl(path: str, obj: Any, mode: int = 0o600) -> None:
    """Append one line and fsync; never rewrites existing content (the
    append-only semantics of audit/journal)."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    line = canonical(obj) + "\n"
    new_file = not os.path.exists(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    if new_file:
        os.chmod(path, mode)


def iter_jsonl(path: str) -> Iterator[dict]:
    try:
        with open(path, encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{lineno}: invalid JSON ({exc})") from exc
    except FileNotFoundError:
        return


def ensure_dir(path: str, mode: int = 0o755) -> None:
    """Create the directory and set its mode (idempotent). Default 0755: the
    ledger must be auditable and self-inspectable."""
    os.makedirs(path, mode=mode, exist_ok=True)
    os.chmod(path, mode)


def secure_dir(path: str) -> None:
    """Sensitive directories (keys / backup / staging): 0700."""
    ensure_dir(path, mode=0o700)


def random_hex(nbytes: int = 32) -> str:
    return secrets.token_hex(nbytes)


def sha256_file(path: str, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return "sha256:" + h.hexdigest()


def sha256_file_or_none(path: str) -> str | None:
    try:
        return sha256_file(path)
    except (FileNotFoundError, IsADirectoryError, PermissionError):
        return None


def sha256_path(path: str) -> str | None:
    """Digest using the ``inventory scan`` convention: links hash their target
    string, files hash their content.

    A symlink cannot use ``sha256_file`` (it would follow the link and disagree
    with the target-string digest recorded at scan time); post-claim drift
    checks must use the same convention as the scan.
    """
    try:
        if os.path.islink(path):
            return "sha256:" + sha256_hex(os.readlink(path))
    except OSError:
        return None
    return sha256_file_or_none(path)
