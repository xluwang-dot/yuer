"""Configuration loading (forked from t0025; t0009 dropped metadata parsing).

Config location: ``<root>/etc/yuer/config.json`` (may be absent).

**Every default is derived relative to ``<root>``**, so with ``--root /`` it is
``/sources/yuer/...`` and with ``--root <tmp>`` it is automatically isolated to
``<tmp>/sources/yuer/...`` — tests need no extra setup.

Fields:

| field | meaning |
|---|---|
| `src_dir` | material directory (user build output / ready-made trees, packing input) |
| `build_dir` | working root: staging and built packages live under it |
| `repo` | repository URL for `update` / `install <name>` / `search` / `list` (e.g. `https://repo.example/chunos`) |
"""

from __future__ import annotations

import json
import os
from typing import Any

from .core.paths import Paths

CONFIG_REL = os.path.join("etc", "yuer", "config.json")


def repo_root() -> str:
    """This repository's root (one level above ``yuer/``)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def stage_root(explicit: str | None = None) -> str:
    """Packaging staging root: ``--stage`` -> ``$YUER_STAGE`` ->
    ``$YUER_HOME/stage`` -> ``<repo>/stage``."""
    if explicit:
        return os.path.abspath(os.path.expanduser(explicit))
    env = os.environ.get("YUER_STAGE")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    home = os.environ.get("YUER_HOME")
    base = os.path.abspath(os.path.expanduser(home)) if home else repo_root()
    return os.path.join(base, "stage")


def split_name_version(dirname: str) -> tuple[str, str]:
    """Split ``bison-3.8.2`` / ``util-linux-2.42.2`` into (name, version).

    Rule: scanning right to left, take the **last hyphen whose next character is
    a digit**. ``foo-1.0-rc1`` -> ``("foo", "1.0-rc1")``.
    """
    text = dirname.rstrip("/")
    for index in range(len(text) - 1, 0, -1):
        if text[index] == "-" and text[index + 1].isdigit():
            name, version = text[:index], text[index + 1:]
            if name and version:
                return name, version
    raise ConfigError(
        f"directory name must be <name>-<version>: {text!r} (e.g. bison-3.8.2)"
    )


class ConfigError(RuntimeError):
    """Configuration missing or unusable."""


def config_path(paths: Paths) -> str:
    return os.path.join(paths.root, CONFIG_REL)


def defaults(paths: Paths) -> dict[str, Any]:
    base = os.path.join(paths.root, "sources", "yuer")
    return {
        "src_dir": os.path.join(base, "src"),
        "build_dir": os.path.join(base, "build"),
    }


def load(paths: Paths) -> dict[str, Any]:
    """Defaults plus user config. A missing or broken user file is **not an
    error**: the defaults are used directly."""
    doc = defaults(paths)
    try:
        with open(config_path(paths), encoding="utf-8") as fh:
            user = json.load(fh)
    except (OSError, ValueError):
        return doc
    if isinstance(user, dict):
        doc.update({key: value for key, value in user.items() if value is not None})
    return doc


def save(paths: Paths, doc: dict[str, Any]) -> str:
    """Write the config file (atomic, 0644). Only tests and
    ``pkgdb init --write-config`` use this."""
    from .core.jsonio import atomic_write_json

    target = config_path(paths)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    atomic_write_json(target, doc, mode=0o644)
    return target


def workdirs(paths: Paths) -> dict[str, str]:
    """Return ``{src, build, dest_root}``, creating the directories when
    needed."""
    doc = load(paths)
    src = str(doc["src_dir"])
    build = str(doc["build_dir"])
    for directory in (src, build):
        os.makedirs(directory, exist_ok=True)
    return {"src": src, "build": build}


def package_dirs(paths: Paths, name: str, version: str = "") -> dict[str, str]:
    """The three directories of a single package: ``SRC_DIR`` is global and
    shared, ``BUILD_DIR`` / ``PKG_DEST`` are per package."""
    dirs = workdirs(paths)
    leaf = f"{name}-{version}" if version else name
    build = os.path.join(dirs["build"], leaf)
    return {
        "src": dirs["src"],
        "build": build,
        "dest": os.path.join(build, "dest"),
    }
