"""Pre/post-transaction asset snapshots and out-of-scope write detection
(02 section 7.3, 04 section 4.5).

Only **baseline assets** are snapshotted: ``ld.so.conf*`` / ``ld.so.cache`` get
a sha256; ``/usr/lib64``, ``/usr/lib``, ``/usr/bin``, ``/usr/share`` and
``/etc`` get their top-level entry names + mode + size + mtime_ns (no full hash,
so transactions are not slowed down).

After the transaction the difference set must be covered entry by entry by the
journal's ``create``/``replace`` records; anything left over is an out-of-scope
write: fail + automatic abort + audit records ``out-of-scope-write``.
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any

from .jsonio import atomic_write_json, load_json, sha256_file_or_none
from .paths import Paths

WATCH_DIRS = ("/usr/lib64", "/usr/lib", "/usr/bin", "/usr/share", "/etc")


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _dir_snapshot(paths: Paths, rel: str) -> dict[str, list[int]] | None:
    full = os.path.join(paths.root, rel.lstrip("/"))
    try:
        names = sorted(os.listdir(full))
    except FileNotFoundError:
        return None
    except OSError:
        return {}
    out: dict[str, list[int]] = {}
    for name in names:
        try:
            st = os.lstat(os.path.join(full, name))
        except OSError:
            continue
        out[name] = [int(st.st_mode), int(st.st_size), int(st.st_mtime_ns)]
    return out


def take(paths: Paths) -> dict[str, Any]:
    return {
        "schema": 1,
        "taken_at": _now(),
        "ld_so": {
            "conf": sha256_file_or_none(paths.ld_so_conf),
            "cache": sha256_file_or_none(paths.ld_so_cache),
            "conf_d": {
                name: sha256_file_or_none(os.path.join(paths.ld_so_conf_d, name))
                for name in _listdir(paths.ld_so_conf_d)
            },
        },
        "dirs": {rel: _dir_snapshot(paths, rel) for rel in WATCH_DIRS},
    }


def _listdir(path: str) -> list[str]:
    try:
        return sorted(os.listdir(path))
    except FileNotFoundError:
        return []


def diff(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """Return a human-readable list of changes (absolute path + action)."""
    changes: list[str] = []

    b_ld, a_ld = before.get("ld_so") or {}, after.get("ld_so") or {}
    for key, rel in (("conf", "etc/ld.so.conf"), ("cache", "etc/ld.so.cache")):
        if b_ld.get(key) != a_ld.get(key):
            changes.append(f"{rel}: {b_ld.get(key)} -> {a_ld.get(key)}")
    b_confd, a_confd = b_ld.get("conf_d") or {}, a_ld.get("conf_d") or {}
    for name in sorted(set(b_confd) | set(a_confd)):
        rel = f"etc/ld.so.conf.d/{name}"
        if name not in b_confd:
            changes.append(f"{rel}: added")
        elif name not in a_confd:
            changes.append(f"{rel}: removed")
        elif b_confd[name] != a_confd[name]:
            changes.append(f"{rel}: content changed")

    b_dirs, a_dirs = before.get("dirs") or {}, after.get("dirs") or {}
    for rel in WATCH_DIRS:
        b = b_dirs.get(rel)
        a = a_dirs.get(rel)
        if b is None and a is None:
            continue
        if (b is None) != (a is None):
            changes.append(f"{rel}: directory appeared/disappeared")
            continue
        b, a = b or {}, a or {}
        for name in sorted(set(b) | set(a)):
            path = f"{rel.rstrip('/')}/{name}"
            if name not in b:
                changes.append(f"{path}: added")
            elif name not in a:
                changes.append(f"{path}: removed")
            elif b[name] != a[name]:
                changes.append(f"{path}: metadata changed")

    return changes


def uncovered(changes: list[str], journal_paths: set[str]) -> list[str]:
    """Drop from the change list the paths already registered in the journal
    (journal paths are relative to root with no leading /).

    When a directory is added the snapshot only reports the directory itself
    (``usr/bin``) while the journal records the files under it
    (``usr/bin/demo``); as long as the journal covers any child path of that
    directory, the directory change counts as covered.
    """
    out: list[str] = []
    for item in changes:
        path = item.split(":", 1)[0].lstrip("/")
        if path in journal_paths:
            continue
        if any(rel.startswith(path + "/") for rel in journal_paths):
            continue
        out.append(item)
    return out


def save(paths: Paths, txn: str, snap: dict[str, Any]) -> str:
    target = os.path.join(paths.state_dir, f"{txn}.snapshot.json")
    atomic_write_json(target, snap)
    return target


def load(paths: Paths, txn: str) -> dict[str, Any] | None:
    target = os.path.join(paths.state_dir, f"{txn}.snapshot.json")
    if not os.path.isfile(target):
        return None
    return load_json(target)
