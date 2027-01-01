"""Configuration loading (t0019: workspace_dir based).

Config location: ``<root>/etc/yuer/config.json`` (may be absent).

**Defaults are derived relative to ``<root>``**, so with ``--root /`` the
default workspace is ``/root/yuer_workspace`` and with ``--root <tmp>`` it is
``<tmp>/root/yuer_workspace`` — tests stay isolated without extra setup.

Fields (v1):

| field | required | meaning |
|---|---|---|
| `config_schema` | no | format version, currently `1`; unknown values are refused |
| `repo` | for repository commands | repository URL (``https://repo.example/chunos``, ``file://...`` or a directory) |
| `workspace_dir` | no | packaging workspace root; subdirectories ``src/ dest/ release/ script/ work/`` |

Precedence for derived directories: explicit CLI flag (``--stage`` / ``--out``
/ ``--work``) -> ``$YUER_STAGE`` (stage only) -> config file -> built-in
default.  A missing config file uses the defaults; **an existing but broken
file is an error** (silence used to hide typos such as a misspelled ``repo``).
"""

from __future__ import annotations

import json
import os
from typing import Any

from .core.paths import Paths

CONFIG_REL = os.path.join("etc", "yuer", "config.json")
CONFIG_SCHEMA = 1
WORKSPACE_SUBDIRS = ("src", "dest", "release", "script", "work")


def repo_root() -> str:
    """This repository's root (one level above ``yuer/``)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ConfigError(RuntimeError):
    """Configuration file exists but is unusable."""


def _paths(root: str | Paths = "/") -> Paths:
    return root if isinstance(root, Paths) else Paths(root)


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


def config_path(paths: Paths) -> str:
    return os.path.join(paths.root, CONFIG_REL)


def _resolve_path(paths: Paths, value: str) -> str:
    value = os.path.expanduser(value)
    if not os.path.isabs(value):
        value = os.path.join(paths.root, value)
    return os.path.abspath(value)


def defaults(paths: Paths) -> dict[str, Any]:
    return {
        "config_schema": CONFIG_SCHEMA,
        "repo": "",
        "workspace_dir": os.path.join(paths.root, "root", "yuer_workspace"),
    }


def load(paths: Paths) -> dict[str, Any]:
    """Defaults plus user config.

    A missing file is fine (defaults are used).  A file that exists but is not
    readable valid JSON with the right types raises :class:`ConfigError`.
    Unknown keys are ignored for forward compatibility.
    """
    doc = defaults(paths)
    target = config_path(paths)
    try:
        with open(target, encoding="utf-8") as fh:
            raw = fh.read()
    except FileNotFoundError:
        return doc
    except OSError as exc:
        raise ConfigError(f"cannot read {target}: {exc}") from None
    try:
        user = json.loads(raw)
    except ValueError as exc:
        raise ConfigError(f"{target}: invalid JSON: {exc}") from None
    if not isinstance(user, dict):
        raise ConfigError(f"{target}: top-level JSON value must be an object")
    if "config_schema" in user:
        schema = user["config_schema"]
        if isinstance(schema, bool) or not isinstance(schema, int) or schema != CONFIG_SCHEMA:
            raise ConfigError(
                f"{target}: unsupported config_schema {schema!r} "
                f"(expected {CONFIG_SCHEMA})"
            )
    if "repo" in user:
        repo = user["repo"]
        if repo is None:
            repo = ""
        if not isinstance(repo, str):
            raise ConfigError(f'{target}: "repo" must be a string')
        doc["repo"] = repo.strip()
    if "workspace_dir" in user:
        workspace = user["workspace_dir"]
        if not isinstance(workspace, str) or not workspace.strip():
            raise ConfigError(
                f'{target}: "workspace_dir" must be a non-empty string'
            )
        doc["workspace_dir"] = _resolve_path(paths, workspace.strip())
    return doc


def save(paths: Paths, doc: dict[str, Any]) -> str:
    """Write the config file (atomic, 0644). Only tests and
    ``pkgdb init --write-config`` use this."""
    from .core.jsonio import atomic_write_json

    target = config_path(paths)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    atomic_write_json(target, doc, mode=0o644)
    return target


# --------------------------------------------------------------------------
# Derived directories
# --------------------------------------------------------------------------
def workspace_dir(paths: Paths, doc: dict[str, Any] | None = None) -> str:
    """The resolved workspace root."""
    return str((doc if doc is not None else load(paths))["workspace_dir"])


def workspace_dirs(paths: Paths, doc: dict[str, Any] | None = None) -> dict[str, str]:
    """All workspace subdirectories (``src/dest/release/script/work``)."""
    base = workspace_dir(paths, doc)
    return {name: os.path.join(base, name) for name in WORKSPACE_SUBDIRS}


def stage_root(explicit: str | None = None, root: str | Paths = "/") -> str:
    """Packaging staging root: ``--stage`` -> ``$YUER_STAGE`` ->
    ``<workspace_dir>/dest``."""
    if explicit:
        return os.path.abspath(os.path.expanduser(explicit))
    env = os.environ.get("YUER_STAGE")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    return workspace_dirs(_paths(root))["dest"]


def out_dir(explicit: str | None = None, root: str | Paths = "/") -> str:
    """Package output root: ``--out`` -> ``<workspace_dir>/release``."""
    if explicit:
        return os.path.abspath(os.path.expanduser(explicit))
    return workspace_dirs(_paths(root))["release"]


def work_dir(explicit: str | None = None, root: str | Paths = "/") -> str:
    """Adapt work directory: ``--work`` -> ``<workspace_dir>/work``."""
    if explicit:
        return os.path.abspath(os.path.expanduser(explicit))
    return workspace_dirs(_paths(root))["work"]


# --------------------------------------------------------------------------
# Legacy helpers (kept for API compatibility; workspace_dir is the source)
# --------------------------------------------------------------------------
def workdirs(paths: Paths) -> dict[str, str]:
    """Return ``{src, build}``, creating the directories when needed."""
    dirs = workspace_dirs(paths)
    for directory in (dirs["src"], dirs["dest"]):
        os.makedirs(directory, exist_ok=True)
    return {"src": dirs["src"], "build": dirs["dest"]}


def package_dirs(paths: Paths, name: str, version: str = "") -> dict[str, str]:
    """The three directories of a single package (legacy helper)."""
    dirs = workdirs(paths)
    leaf = f"{name}-{version}" if version else name
    build = os.path.join(dirs["build"], leaf)
    return {
        "src": dirs["src"],
        "build": build,
        "dest": os.path.join(build, "dest"),
    }
