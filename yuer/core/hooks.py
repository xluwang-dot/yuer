"""postinstall / preremove / preinstall hook entries (declarative; **never runs
scripts from the package**).

A package declares entries in its manifest ``hooks``. Two kinds of entries
exist (both validated against yuer's whitelist, never against package code):

- **actions** (``ldconfig``, ``udev-reload``, ...) — yuer runs them itself;
- **checks** (``user-exists:sshd``, ``dir-exists:/var/lib/sshd``, ...) — yuer
  only evaluates them (read-only); when a check fails, yuer prints the script
  shipped under ``usr/share/yuer/actions/<pkg>/<phase>.sh`` for the user to
  run. The script is data: yuer never executes it.

Design constraints (t0004 section 3, t0008):

- Whitelist is versioned: adding an action/check means changing yuer itself; an
  old yuer cannot install a package that uses a new entry (acceptable).
- Actions must be idempotent: reinstall/upgrade replays them.
- Missing tools / action failures are warnings (W) and never fail an install.
"""

from __future__ import annotations

# Action name -> the set of phases it belongs to. One action may appear in
# several phases (e.g. ldconfig).
PHASES: dict[str, frozenset[str]] = {
    "ldconfig": frozenset({"postinstall", "preremove"}),
    "install-info": frozenset({"postinstall"}),
    "install-info-remove": frozenset({"preremove"}),
    "make-ca": frozenset({"postinstall"}),
    "fc-cache": frozenset({"postinstall", "preremove"}),
    "icon-cache": frozenset({"postinstall", "preremove"}),
    "desktop-db": frozenset({"postinstall", "preremove"}),
    "mime-db": frozenset({"postinstall", "preremove"}),
    "pixbuf-loaders": frozenset({"postinstall", "preremove"}),
    "immodules": frozenset({"postinstall", "preremove"}),
    "daemon-reload": frozenset({"postinstall", "preremove"}),
    "hwdb": frozenset({"postinstall"}),
    "udev-reload": frozenset({"postinstall", "preremove"}),
    "sysusers": frozenset({"postinstall"}),
}

ACTIONS = frozenset(PHASES)

# Check (trigger) name -> the set of phases it may be used in.
CHECK_PHASES: frozenset[str] = frozenset({"preinstall", "postinstall"})
CHECKS: dict[str, frozenset[str]] = {
    "user-exists": CHECK_PHASES,
    "group-exists": CHECK_PHASES,
    "file-exists": CHECK_PHASES,
    "dir-exists": CHECK_PHASES,
    "command-exists": CHECK_PHASES,
    "line-in-file": CHECK_PHASES,
    "user-in-group": CHECK_PHASES,
    "uid-eq": CHECK_PHASES,
}

# The two pre-existing phases (frozen in schema=2): every package must provide
# them (they may be empty arrays).
HOOK_PHASES = ("postinstall", "preremove")
# Optional phase: default = no precondition (old packages lack the key and need
# no repack). It may only contain checks today (no automatic actions).
OPTIONAL_PHASES = ("preinstall",)
ALL_PHASES = HOOK_PHASES + OPTIONAL_PHASES


def is_action(entry: object) -> bool:
    """Whether a hooks entry is an action name (not a check)."""
    return isinstance(entry, str) and entry in PHASES


def is_check(entry: object) -> bool:
    """Whether a hooks entry is a parameterized check ``verb:arg``."""
    if not isinstance(entry, str) or ":" not in entry:
        return False
    return entry.split(":", 1)[0] in CHECKS


def _is_name(value: str) -> bool:
    return bool(value) and ":" not in value and "/" not in value and not any(
        char.isspace() for char in value
    )


def _is_abs_path(value: str) -> bool:
    if not value.startswith("/") or "\x00" in value:
        return False
    return all(part not in ("", ".", "..") for part in value.split("/")[1:])


def _check_args(verb: str, arg: str) -> str | None:
    if verb in ("user-exists", "group-exists"):
        if not _is_name(arg):
            return f"{verb}: invalid name: {arg!r}"
        return None
    if verb in ("file-exists", "dir-exists"):
        if not _is_abs_path(arg):
            return f"{verb}: path must be absolute without '..': {arg!r}"
        return None
    if verb == "command-exists":
        if not _is_name(arg):
            return f"{verb}: invalid command name: {arg!r}"
        return None
    if verb == "line-in-file":
        if ":" not in arg:
            return f"{verb}: expected <path>:<text>, got {arg!r}"
        path, text = arg.split(":", 1)
        if not _is_abs_path(path) or not text.strip():
            return f"{verb}: expected <absolute path>:<text>, got {arg!r}"
        return None
    if verb == "user-in-group":
        parts = arg.split(":")
        if len(parts) != 2 or not all(_is_name(part) for part in parts):
            return f"{verb}: expected <user>:<group>, got {arg!r}"
        return None
    if verb == "uid-eq":
        parts = arg.split(":")
        if len(parts) != 2 or not _is_name(parts[0]) or not parts[1].isdigit():
            return f"{verb}: expected <user>:<uid>, got {arg!r}"
        return None
    return f"unknown check {verb!r}"


def check(action: str, phase: str) -> str | None:
    """Validate an action entry (kept for callers that only pass actions)."""
    if not isinstance(action, str) or not action:
        return f"{phase}: illegal action name: {action!r}"
    if action not in PHASES:
        return (
            f"{phase}: unknown action {action!r} "
            f"(whitelist: {', '.join(sorted(ACTIONS))})"
        )
    if phase not in PHASES[action]:
        allowed = ", ".join(sorted(PHASES[action]))
        return f"{phase}: action {action!r} not allowed in this phase (only {allowed})"
    return None


def validate_entry(entry: object, phase: str) -> str | None:
    """Validate one hooks entry: either an action name or a check ``verb:arg``."""
    if not isinstance(entry, str) or not entry:
        return f"{phase}: illegal hook entry: {entry!r}"
    if entry in PHASES:
        return check(entry, phase)
    if ":" in entry:
        verb, arg = entry.split(":", 1)
        if verb in CHECKS:
            if phase not in CHECKS[verb]:
                allowed = ", ".join(sorted(CHECKS[verb]))
                return (
                    f"{phase}: check {verb!r} not allowed in this phase "
                    f"(only {allowed})"
                )
            return _check_args(verb, arg)
        return (
            f"{phase}: unknown check {verb!r} "
            f"(whitelist: {', '.join(sorted(CHECKS))})"
        )
    return check(entry, phase)


def is_action_allowed(action: str, phase: str) -> bool:
    """Whether the action may run in the phase (internal helper)."""
    return action in PHASES and phase in PHASES[action]
