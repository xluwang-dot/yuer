"""Trigger (check) evaluation for hooks: read-only checks under ``--root``.

A check entry has the form ``<verb>:<arg>``. Evaluation never executes package
code and never touches the host: users/groups are read from
``<root>/etc/passwd`` and ``<root>/etc/group`` (no NSS lookups), paths are
joined under ``<root>``.
"""

from __future__ import annotations

import os
from typing import Any, Iterable

from .core import hooks as hookdefs
from .core.paths import Paths


def _rooted(paths: Paths, path: str) -> str:
    return os.path.join(paths.root, path.lstrip("/"))


def _read_text(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def _passwd(paths: Paths) -> dict[str, tuple[int, int]]:
    """name -> (uid, gid) from ``<root>/etc/passwd``."""
    text = _read_text(os.path.join(paths.root, "etc", "passwd"))
    users: dict[str, tuple[int, int]] = {}
    for line in (text or "").splitlines():
        if not line or line.lstrip().startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 4:
            continue
        try:
            uid, gid = int(parts[2]), int(parts[3])
        except ValueError:
            continue
        users[parts[0]] = (uid, gid)
    return users


def _groups(paths: Paths) -> dict[str, tuple[int, set[str]]]:
    """name -> (gid, members) from ``<root>/etc/group``."""
    text = _read_text(os.path.join(paths.root, "etc", "group"))
    groups: dict[str, tuple[int, set[str]]] = {}
    for line in (text or "").splitlines():
        if not line or line.lstrip().startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 4:
            continue
        try:
            gid = int(parts[2])
        except ValueError:
            continue
        members = {member for member in parts[3].split(",") if member}
        groups[parts[0]] = (gid, members)
    return groups


def _is_executable(path: str) -> bool:
    try:
        if not os.path.isfile(path):
            return False
        return bool(os.stat(path).st_mode & 0o111)
    except OSError:
        return False


def _evaluate_one(paths: Paths, verb: str, arg: str) -> bool:
    if verb == "user-exists":
        return arg in _passwd(paths)
    if verb == "group-exists":
        return arg in _groups(paths)
    if verb == "file-exists":
        return os.path.isfile(_rooted(paths, arg))
    if verb == "dir-exists":
        return os.path.isdir(_rooted(paths, arg))
    if verb == "command-exists":
        for directory in ("usr/bin", "usr/sbin", "bin", "sbin"):
            if _is_executable(os.path.join(paths.root, directory, arg)):
                return True
        return False
    if verb == "line-in-file":
        path, text = arg.split(":", 1)
        content = _read_text(_rooted(paths, path))
        if content is None:
            return False
        wanted = text.strip()
        return any(line.strip() == wanted for line in content.splitlines())
    if verb == "user-in-group":
        user, group = arg.split(":", 1)
        users = _passwd(paths)
        groups = _groups(paths)
        if user not in users or group not in groups:
            return False
        _uid, primary_gid = users[user]
        gid, members = groups[group]
        return primary_gid == gid or user in members
    if verb == "uid-eq":
        user, want = arg.split(":", 1)
        users = _passwd(paths)
        if user not in users:
            return False
        return users[user][0] == int(want)
    return False


def evaluate(paths: Paths, entries: Iterable[Any], phase: str) -> list[str]:
    """Return the check entries (in order) that are not satisfied."""
    failures: list[str] = []
    for entry in entries or []:
        if not hookdefs.is_check(entry):
            continue
        verb, arg = str(entry).split(":", 1)
        try:
            ok = _evaluate_one(paths, verb, arg)
        except Exception:
            ok = False
        if not ok:
            failures.append(str(entry))
    return failures


def script_path(pkg: str, phase: str) -> str:
    """Relative path of the user-run script shipped by a package."""
    return f"usr/share/yuer/actions/{pkg}/{phase}.sh"
