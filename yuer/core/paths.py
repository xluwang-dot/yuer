"""Paths and directory layout (02 section 6).

Every path derives from ``--root``: after ``Paths(root)`` each attribute is an
absolute path string, so callers never concatenate ``root`` themselves and cannot
miss one (NFR-010 testability).
"""

from __future__ import annotations

import os
from dataclasses import dataclass


class NotInitialized(RuntimeError):
    """Ledger directory missing or lacking a key file."""


def src_root_default() -> str:
    """Source/build root: ``$YUER_SRC_ROOT`` wins, default ``~/build/yuer``.

    FHS has no convention for a "user build directory", so ``/sources`` is not
    hardcoded; users with a habit point the environment variable at their own
    directory.
    """
    raw = os.environ.get("YUER_SRC_ROOT") or os.path.join(
        os.path.expanduser("~"), "build", "yuer"
    )
    return os.path.abspath(os.path.expanduser(raw))


@dataclass(frozen=True)
class Paths:
    """The path set rooted at ``root``."""

    root: str = "/"

    def __post_init__(self) -> None:
        object.__setattr__(self, "root", os.path.abspath(self.root))

    # ---- yuer private dirs (0700) ----
    @property
    def lib(self) -> str:
        return os.path.join(self.root, "var/lib/yuer")

    @property
    def pkgdb(self) -> str:
        return os.path.join(self.lib, "pkgdb.json")

    @property
    def files_dir(self) -> str:
        return os.path.join(self.lib, "files")

    @property
    def manifest_dir(self) -> str:
        return os.path.join(self.lib, "manifest")

    @property
    def manifests_dir(self) -> str:
        """Verbatim archive of installed packages' ``manifest.json`` (the
        credential of ledger v2)."""
        return os.path.join(self.lib, "manifests")

    @property
    def state_dir(self) -> str:
        return os.path.join(self.lib, "state")

    @property
    def journal_dir(self) -> str:
        return os.path.join(self.lib, "journal")

    @property
    def audit_dir(self) -> str:
        return os.path.join(self.lib, "audit")

    @property
    def audit_head(self) -> str:
        return os.path.join(self.audit_dir, "head")

    @property
    def logs_dir(self) -> str:
        return os.path.join(self.lib, "logs")

    @property
    def builds_dir(self) -> str:
        """Source build records: /var/lib/yuer/builds/<pkg>-<ver>/ (options and logs)."""
        return os.path.join(self.lib, "builds")

    @property
    def cache_dir(self) -> str:
        return os.path.join(self.lib, "cache")

    @property
    def backup_dir(self) -> str:
        return os.path.join(self.lib, "backup")

    @property
    def inventory(self) -> str:
        return os.path.join(self.lib, "inventory.json")

    @property
    def inventory_local(self) -> str:
        return os.path.join(self.lib, "inventory.local.json")

    @property
    def lock(self) -> str:
        return os.path.join(self.lib, "lock")

    # ---- repository cache (server data fetched by `yuer update`) ----
    @property
    def server_dir(self) -> str:
        return os.path.join(self.lib, "server")

    @property
    def server_index(self) -> str:
        """Cached repository index (raw bytes as fetched by `yuer update`)."""
        return os.path.join(self.server_dir, "index.json")

    @property
    def server_meta(self) -> str:
        """Cache credentials: source url, fetched_at, etag, sha256(index.json)."""
        return os.path.join(self.server_dir, "index.meta.json")

    # ---- host-side paths (read-only or transaction-scoped) ----
    @property
    def log_packages(self) -> str:
        return os.path.join(self.root, "var/log/packages")

    @property
    def etc(self) -> str:
        return os.path.join(self.root, "etc")

    @property
    def ld_so_conf(self) -> str:
        return os.path.join(self.etc, "ld.so.conf")

    @property
    def ld_so_conf_d(self) -> str:
        return os.path.join(self.etc, "ld.so.conf.d")

    @property
    def ld_so_cache(self) -> str:
        return os.path.join(self.etc, "ld.so.cache")

    # ---- lifecycle ----
    def require_initialized(self) -> None:
        if not os.path.isfile(self.pkgdb):
            raise NotInitialized(
                f"not initialized: missing {self.pkgdb} (the first install creates the ledger)"
            )

    def all_dirs(self) -> tuple[str, ...]:
        return (
            self.lib,
            self.files_dir,
            self.manifest_dir,
            self.manifests_dir,
            self.state_dir,
            self.journal_dir,
            self.audit_dir,
            self.logs_dir,
            self.builds_dir,
            self.cache_dir,
            self.backup_dir,
        )
