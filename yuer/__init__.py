"""yuer — LFS/ChunOS binary package manager (t0009 rework).

This module only holds version constants, so submodules never import each
other.

The ledger (pkgdb) and the audit/transaction layer carry two separate version
numbers:

- ``PKGDB_SCHEMA``: the ledger structure version. 2 since 2026-12-20 (install
  facts plus the package's verbatim credential only); a v1 ledger is upgraded
  by the one-shot script ``scripts/legacy/upgrade-ledger-v2.py`` and is not
  readable at runtime.
- ``AUDIT_SCHEMA``: the version of audit records and transaction state
  snapshots; stays at 1.
"""

__version__ = "0.4.3"

PKGDB_SCHEMA = 2
AUDIT_SCHEMA = 1
