"""Execute yuer-side hook actions (``postinstall`` / ``preremove``).

Only whitelisted action names run here; package scripts are never executed
(they are printed to the user by the CLI when a check fails). A missing tool
or a failing command is reported as a warning: the transaction continues and
still succeeds (W level, 2026-12-26 decision).
"""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import Any, Callable

from .core import hooks as hookdefs
from .core.paths import Paths

TIMEOUT = 120


def _rooted(paths: Paths, rel: str) -> str:
    rel = rel.lstrip("/")
    if paths.root == "/":
        return "/" + rel
    return os.path.join(paths.root, rel)


def _which(name: str) -> str | None:
    return shutil.which(name)


def _run(argv: list[str]) -> str | None:
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, timeout=TIMEOUT, check=False
        )
    except FileNotFoundError:
        return "not found (skipped)"
    except subprocess.TimeoutExpired:
        return f"timed out after {TIMEOUT}s"
    except OSError as exc:
        return str(exc)
    if proc.returncode != 0:
        lines = (proc.stderr or proc.stdout or "").strip().splitlines()
        tail = lines[-1][:160] if lines else ""
        return f"exit {proc.returncode}" + (f": {tail}" if tail else "")
    return None


def _h_ldconfig(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("ldconfig") or (
        "/sbin/ldconfig" if os.path.exists("/sbin/ldconfig") else None
    )
    if not exe:
        return "ldconfig not found (skipped)"
    argv = [exe]
    if paths.root != "/":
        argv += ["-r", paths.root]
    return _run(argv)


def _h_install_info(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("install-info")
    if not exe:
        return "install-info not found (skipped)"
    dir_file = _rooted(paths, "usr/share/info/dir")
    for rel in doc.get("info_files") or []:
        full = _rooted(paths, str(rel))
        if not os.path.isfile(full):
            continue
        error = _run([exe, f"--dir-file={dir_file}", full])
        if error:
            return error
    return None


def _h_install_info_remove(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("install-info")
    if not exe:
        return "install-info not found (skipped)"
    dir_file = _rooted(paths, "usr/share/info/dir")
    for rel in doc.get("info_files") or []:
        full = _rooted(paths, str(rel))
        if not os.path.isfile(full):
            continue
        error = _run([exe, "--remove", f"--dir-file={dir_file}", full])
        if error:
            return error
    return None


def _h_make_ca(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("make-ca") or (
        "/usr/sbin/make-ca" if os.path.exists("/usr/sbin/make-ca") else None
    )
    if not exe:
        return "make-ca not found (skipped)"
    if paths.root != "/":
        return "skipped (root is not /)"
    return _run([exe, "-g"])


def _h_fc_cache(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("fc-cache")
    if not exe:
        return "fc-cache not found (skipped)"
    if paths.root != "/":
        return "skipped (root is not /)"
    return _run([exe, "-f"])


def _h_icon_cache(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("gtk-update-icon-cache")
    if not exe:
        return "gtk-update-icon-cache not found (skipped)"
    themes: set[str] = set()
    for row in doc.get("files") or []:
        path = str(row.get("path") or "")
        parts = path.split("/")
        if (
            len(parts) == 5
            and parts[:3] == ["usr", "share", "icons"]
            and parts[4] == "index.theme"
        ):
            themes.add(parts[3])
    for theme in sorted(themes):
        theme_dir = _rooted(paths, f"usr/share/icons/{theme}")
        if not os.path.isdir(theme_dir):
            continue
        error = _run([exe, "-f", "-t", theme_dir])
        if error:
            return error
    return None


def _h_desktop_db(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("update-desktop-database")
    if not exe:
        return "update-desktop-database not found (skipped)"
    directory = _rooted(paths, "usr/share/applications")
    if not os.path.isdir(directory):
        return None
    return _run([exe, directory])


def _h_mime_db(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("update-mime-database")
    if not exe:
        return "update-mime-database not found (skipped)"
    directory = _rooted(paths, "usr/share/mime")
    if not os.path.isdir(directory):
        return None
    return _run([exe, directory])


def _pixbuf_cache_dir() -> str | None:
    """The loaders.cache directory, read from gdk-pixbuf-2.0.pc.

    ``gdk-pixbuf-query-loaders --update-cache`` writes the cache with
    ``g_file_set_contents``: when its directory is missing it prints an error
    but still exits 0.  A gdk-pixbuf built without any loader (2026-12-31:
    the old loaders are disabled in favour of glycin) never creates
    /usr/lib/gdk-pixbuf-2.0/2.10.0, so the cache would be silently skipped.
    """
    for tool in ("pkg-config", "pkgconf"):
        exe = _which(tool)
        if not exe:
            continue
        try:
            proc = subprocess.run(
                [exe, "--variable=gdk_pixbuf_cache_file", "gdk-pixbuf-2.0"],
                capture_output=True, text=True, timeout=TIMEOUT, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        path = (proc.stdout or "").strip()
        if proc.returncode == 0 and path:
            return os.path.dirname(path)
    return None


def _h_pixbuf_loaders(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("gdk-pixbuf-query-loaders")
    if not exe:
        return "gdk-pixbuf-query-loaders not found (skipped)"
    if paths.root != "/":
        return "skipped (root is not /)"
    cache_dir = _pixbuf_cache_dir()
    if cache_dir:
        try:
            os.makedirs(cache_dir, exist_ok=True)
        except OSError as exc:
            return f"cannot create {cache_dir}: {exc}"
    return _run([exe, "--update-cache"])


def _h_immodules(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("gtk-query-immodules-3.0")
    if not exe:
        return "gtk-query-immodules-3.0 not found (skipped)"
    if paths.root != "/":
        return "skipped (root is not /)"
    return _run([exe, "--update-cache"])


def _h_daemon_reload(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("systemctl")
    if not exe:
        return "systemctl not found (skipped)"
    if paths.root != "/":
        return "skipped (root is not /)"
    return _run([exe, "daemon-reload"])


def _h_hwdb(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("systemd-hwdb")
    if not exe:
        return "systemd-hwdb not found (skipped)"
    if paths.root != "/":
        return "skipped (root is not /)"
    return _run([exe, "update"])


def _h_udev_reload(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("udevadm")
    if not exe:
        return "udevadm not found (skipped)"
    if paths.root != "/":
        return "skipped (root is not /)"
    return _run([exe, "control", "--reload-rules"])


def _h_sysusers(paths: Paths, doc: dict[str, Any]) -> str | None:
    exe = _which("systemd-sysusers")
    if not exe:
        return "systemd-sysusers not found (skipped)"
    argv = [exe]
    if paths.root != "/":
        argv.append(f"--root={paths.root}")
    return _run(argv)


Handler = Callable[[Paths, dict[str, Any]], "str | None"]

HANDLERS: dict[str, Handler] = {
    "ldconfig": _h_ldconfig,
    "install-info": _h_install_info,
    "install-info-remove": _h_install_info_remove,
    "make-ca": _h_make_ca,
    "fc-cache": _h_fc_cache,
    "icon-cache": _h_icon_cache,
    "desktop-db": _h_desktop_db,
    "mime-db": _h_mime_db,
    "pixbuf-loaders": _h_pixbuf_loaders,
    "immodules": _h_immodules,
    "daemon-reload": _h_daemon_reload,
    "hwdb": _h_hwdb,
    "udev-reload": _h_udev_reload,
    "sysusers": _h_sysusers,
}


def run_actions(paths: Paths, doc: dict[str, Any], phase: str) -> list[str]:
    """Run the action entries of ``hooks.<phase>``; return warnings (W level)."""
    hooks = doc.get("hooks") if isinstance(doc, dict) else None
    entries = (hooks or {}).get(phase) if isinstance(hooks, dict) else None
    warnings: list[str] = []
    for entry in entries or []:
        if not hookdefs.is_action(entry):
            continue
        if not hookdefs.is_action_allowed(entry, phase):
            warnings.append(f"hook {phase}: {entry} not allowed in this phase (skipped)")
            continue
        handler = HANDLERS.get(entry)
        if handler is None:
            warnings.append(f"hook {phase}: {entry}: no handler (skipped)")
            continue
        message = handler(paths, doc)
        if message:
            warnings.append(f"hook {phase}: {entry}: {message}")
    return warnings
