"""Error types and exit-code mapping (t0027-S1 / formerly t0007).

Rule: **the exception type decides the exit code**, the command layer only maps
it — business code never does `return 3`.

| exception | exit code | meaning |
|---|---:|---|
| `UsageError` | 2 | bad usage / illegal tree |
| `ConflictError` | 3 | conflict with an owned file |
| `SourceError` / `InstallError` | 4 | unsatisfiable dependency / install failed |
| `NotReady` | 5 | not initialized / metadata not ready |
| `VerifyFailed` | 6 | verification failed (includes hard disk stop) |
| `NotInstalled` | 0 | idempotent: it was not installed anyway |
"""

from __future__ import annotations


class YuerError(RuntimeError):
    """Base class of all yuer business exceptions."""

    code = 1


class UsageError(YuerError):
    code = 2


class ConflictError(YuerError):
    code = 3


class SourceError(YuerError):
    code = 4


class InstallError(YuerError):
    code = 4


class PreconditionError(InstallError):
    """A preinstall hook check failed; nothing has been written to the system."""

    def __init__(
        self,
        message: str,
        *,
        package: str = "",
        phase: str = "preinstall",
        checks: list[str] | None = None,
        script: str | None = None,
        script_text: str | None = None,
        prompted: bool = False,
    ) -> None:
        super().__init__(message)
        self.package = package
        self.phase = phase
        self.checks = list(checks or [])
        self.script = script
        self.script_text = script_text
        self.prompted = prompted


class NotReady(YuerError):
    code = 5


class VerifyFailed(YuerError):
    code = 6


class NotInstalled(YuerError):
    code = 0


class RepoError(YuerError):
    """Repository access failed (missing/invalid index, network, unknown package)."""

    code = 1


class TreeSecurityError(UsageError):
    """The staging tree violates the landing whitelist (keeps core.tree's
    semantics)."""


def exit_code(exc: BaseException) -> int:
    """Map an exception to an exit code; unknown exceptions count as 1."""
    return int(getattr(exc, "code", 1))
