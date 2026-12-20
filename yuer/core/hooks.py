"""postinstall / preremove action whitelist (declarative; **never runs scripts
from the package**).

A package may only declare **action names** in its manifest ``hooks``; the
arguments are derived by yuer from the manifest (e.g. ``install-info`` uses
``info_files``, ``icon-cache`` uses ``usr/share/icons/*/index.theme`` from
files). The execution engine lands in 0.2.0's S2; this module only owns the
whitelist and validity checks, shared by pack and install.

Design constraints (t0004 section 3):

- Whitelist is versioned: adding an action means changing yuer itself; an old
  yuer cannot install a package that uses a new action (acceptable).
- Actions must be idempotent: reinstall/upgrade replays them.
- Missing tools are skipped (W level) and must never fail the install.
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
    "daemon-reload": frozenset({"postinstall", "preremove"}),
    "hwdb": frozenset({"postinstall"}),
}

ACTIONS = frozenset(PHASES)
# The two pre-existing phases (frozen in schema=2): every package must provide
# them (they may be empty arrays).
HOOK_PHASES = ("postinstall", "preremove")
# Optional phase: default = no precondition (old packages lack the key and need
# no repack); the phase itself may grow, but its actions stay whitelist-bound.
# There are no preinstall actions yet.
OPTIONAL_PHASES = ("preinstall",)
ALL_PHASES = HOOK_PHASES + OPTIONAL_PHASES


def is_action(name: str, phase: str) -> bool:
    """Whether the action is allowed in ``phase``."""
    return name in PHASES and phase in PHASES[name]


def check(action: str, phase: str) -> str | None:
    """Return a problem description; ``None`` when legal."""
    if not isinstance(action, str) or not action:
        return f"{phase}: illegal action name: {action!r}"
    if action not in PHASES:
        return f"{phase}: unknown action {action!r} (whitelist: {', '.join(sorted(ACTIONS))})"
    if phase not in PHASES[action]:
        allowed = ", ".join(sorted(PHASES[action]))
        return f"{phase}: action {action!r} not allowed in this phase (only {allowed})"
    return None
