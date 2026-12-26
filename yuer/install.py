"""Install / remove / query (t0009-S3).

- ``install``: extract -> validate -> conflict pre-check (D13) -> ``/etc``
  decisions -> transaction merge (journal + backup) -> ledger -> post
  verification -> audit; upgrades handle orphans per D14.
- ``remove``: undo in reverse order, keep ``/etc``; hard protection for the
  base layer.
- ``list``: ledger query.

The on-disk ledger text format follows what the forked ``verify.py`` expects:
``files/<name>`` one path per line (directories carry a trailing ``/``);
``manifest/<name>`` first line ``# yuer manifest v1``, second line the column
names, then ``path\\tsha256\\tmode\\towner\\tgroup\\tsize``.
"""

from __future__ import annotations

import fnmatch
import json
import lzma
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
from dataclasses import dataclass, field
from typing import Any, Callable

from . import hookrun
from . import triggers
from .core import chunfile
from .core import ext as extlib
from .core import hooks as hookdefs
from .core import manifest as mf
from .core.audit import Audit
from .core.errors import (
    ConflictError,
    InstallError,
    NotInstalled,
    PreconditionError,
    UsageError,
    VerifyFailed,
)
from .core.journal import Journal
from .core.jsonio import (
    atomic_copy,
    atomic_write_json,
    atomic_write_text,
    sha256_file,
    sha256_file_or_none,
)
from .core.paths import Paths
from .core.progress import Progress
from .core.store import PkgDB
from .core.tree import Member, TreeSecurityError, inspect as inspect_tree
from .core.txn import Transaction, new_txn_id
from .verify import E, Finding, refresh_loader, verify_artifacts

MANIFEST_HEADER = "# yuer manifest v1"
Ask = Callable[[str, str, str], str]  # (path, old, new) -> overwrite|keep|abort


@dataclass
class Item:
    path: str
    act: str                      # create_dir|create|replace|delete|keep|noop
    member: Member | None = None
    reason: str = ""
    user_etc: bool = False        # user-confirmed /etc overwrite (creates .old.N)


@dataclass
class Plan:
    name: str
    version: str
    items: list[Item] = field(default_factory=list)
    decisions: list[dict[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for item in self.items:
            out[item.act] = out.get(item.act, 0) + 1
        return out


# --------------------------------------------------------------------------
# Ledger and package loading
# --------------------------------------------------------------------------
def ensure_ledger(paths: Paths) -> None:
    if os.path.isfile(paths.pkgdb):
        return
    for directory in paths.all_dirs():
        os.makedirs(directory, exist_ok=True)


def _db(paths: Paths) -> dict[str, Any]:
    store = PkgDB(paths)
    return store.load() if store.exists() else store.new()


def _save_db(paths: Paths, db: dict[str, Any]) -> None:
    PkgDB(paths).save(db)


def _safe_rel(rel: str) -> str:
    if not rel or rel.startswith("/") or "\x00" in rel:
        raise InstallError(f"illegal path in package: {rel!r}")
    if any(part in ("", ".", "..") for part in rel.split("/")):
        raise InstallError(f"illegal path in package: {rel}")
    return rel


def _extract(tf: tarfile.TarFile, stage: str) -> None:
    """Extract only the ``data/`` subtree; create paths ourselves, never trust
    the tar."""
    dir_modes: dict[str, int] = {}
    hardlinks: list[tuple[str, str]] = []
    for info in tf.getmembers():
        name = info.name
        if name in ("manifest.json", "./manifest.json"):
            continue
        if name in (extlib.MEMBER_NAME, "./" + extlib.MEMBER_NAME):
            # Optional root-level extension member: read and validated by
            # load_package, never extracted into the system tree.
            if not info.isfile():
                raise InstallError(
                    f"{extlib.MEMBER_NAME} in package must be a regular file"
                )
            continue
        if name in ("data", "./data", "data/", "./data/"):
            continue
        for prefix in ("data/", "./data/"):
            if name.startswith(prefix):
                rel = _safe_rel(name[len(prefix):])
                break
        else:
            raise InstallError(f"member outside data/ in package: {name}")
        target = os.path.join(stage, rel)
        parent = os.path.dirname(target)
        if info.isdir():
            os.makedirs(target, exist_ok=True)
            dir_modes[target] = info.mode
        elif info.issym():
            os.makedirs(parent, exist_ok=True)
            if os.path.lexists(target):
                os.unlink(target)
            os.symlink(info.linkname, target)
        elif info.islnk():
            hardlinks.append((info.linkname, target))
        elif info.isfile():
            os.makedirs(parent, exist_ok=True)
            src = tf.extractfile(info)
            if src is None:
                raise InstallError(f"{rel}: cannot read content")
            with open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            # Preserve setuid/setgid (t0003): when a tar member carries 4755
            # it must land in the temp tree as-is, otherwise inspect_tree reads
            # a mode that already lost setuid; manifest validation then passes
            # (it trusts the suid declaration) but 4755 cannot be restored on
            # disk.
            os.chmod(target, info.mode & 0o7777)
        else:
            raise InstallError(f"{rel}: device/FIFO not allowed")
    for linkname, target in hardlinks:
        for prefix in ("data/", "./data/"):
            if linkname.startswith(prefix):
                linkrel = _safe_rel(linkname[len(prefix):])
                break
        else:
            raise InstallError(f"illegal hard link target: {linkname}")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        os.link(os.path.join(stage, linkrel), target)
    for target, mode in sorted(dir_modes.items(), key=lambda kv: kv[0].count("/"), reverse=True):
        os.chmod(target, mode & 0o7777)


def _load_ext(tf: tarfile.TarFile, package: str) -> dict[str, Any]:
    """Read the optional tar root-level ``ext.json``; absent = empty extension
    (legal for old packages).

    Unknown namespaces and future ``ext_schema`` values are tolerated and
    ignored; illegal structure or types reject the package.
    """
    names = {extlib.MEMBER_NAME, "./" + extlib.MEMBER_NAME}
    found = [item for item in tf.getmembers() if item.name in names]
    if not found:
        return extlib.empty()
    if len(found) > 1:
        raise InstallError(f"{package}: {extlib.MEMBER_NAME} appears more than once")
    member = found[0]
    if not member.isfile():
        raise InstallError(
            f"{package}: {extlib.MEMBER_NAME} must be a regular file"
        )
    if member.size > extlib.MAX_BYTES:
        raise InstallError(
            f"{package}: {extlib.MEMBER_NAME} exceeds the {extlib.MAX_BYTES} byte limit"
        )
    handle = tf.extractfile(member)
    if handle is None:
        raise InstallError(f"{package}: {extlib.MEMBER_NAME} is unreadable")
    data = handle.read(extlib.MAX_BYTES + 1)
    try:
        return extlib.loads(data, where=f"{package}: {extlib.MEMBER_NAME}")
    except extlib.ExtError as exc:
        raise InstallError(str(exc)) from None


def load_package(
    package: str,
    *,
    progress: bool = False,
) -> tuple[dict[str, Any], list[Member], str, dict[str, Any], bytes]:
    """Extract and validate a package; return
    ``(manifest, members, stage, ext, manifest_raw)``."""
    package = os.path.abspath(package)
    if not os.path.isfile(package):
        raise InstallError(f"package file not found: {package}")
    if package.endswith(".yuerpkg"):
        raise InstallError(
            f"old suffix .yuerpkg has been renamed to .chun: {package}\n"
            "  repack with yuer (the same `yuer <name-version>` command produces .chun)"
        )
    mib = 1 << 20
    compressed = max(0, os.path.getsize(package) - len(chunfile.MAGIC))
    unpack_prog = Progress(
        max(1, (compressed + mib - 1) // mib), "unpack",
        enabled=progress, step=8,
    )
    verify_prog = Progress(0, "verify", enabled=progress)
    stage = tempfile.mkdtemp(prefix="yuer-stage-")
    try:
        try:
            with chunfile.open_archive(package, progress=unpack_prog) as tf:
                try:
                    member = tf.getmember("manifest.json")
                except KeyError:
                    raise InstallError(f"{package}: missing manifest.json") from None
                handle = tf.extractfile(member)
                if handle is None:
                    raise InstallError(f"{package}: manifest.json is unreadable")
                manifest_raw = handle.read()
                try:
                    doc = json.loads(manifest_raw)
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    raise InstallError(
                        f"{package}: manifest.json is not valid JSON ({exc})"
                    ) from None
                problems = mf.validate(doc)
                if problems:
                    raise InstallError("invalid manifest: " + "; ".join(problems))
                ext_doc = _load_ext(tf, package)
                _extract(tf, stage)
            unpack_prog.close()
        except (chunfile.NotChunError, tarfile.TarError, OSError, lzma.LZMAError) as exc:
            unpack_prog.close()
            raise InstallError(
                f"not a valid .chun package: {package} ({exc})\n"
                "  old-format packages are incompatible; repack with yuer"
            ) from None
        verify_prog.total = len(doc.get("files") or [])
        verify_prog.enabled = progress and verify_prog.total > 0
        members = inspect_tree(stage, progress=verify_prog)
        verify_prog.close()
        mf.check_policy(members)
        _match_manifest(doc, members)
    except (TreeSecurityError, mf.ManifestError, InstallError):
        shutil.rmtree(stage, ignore_errors=True)
        raise
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return doc, members, stage, ext_doc, manifest_raw


def _match_manifest(doc: dict[str, Any], members: list[Member]) -> None:
    rows = {row["path"]: row for row in doc["files"]}
    got = {member.path: member for member in members}
    if set(rows) != set(got):
        extra = sorted(set(got) - set(rows))[:3]
        missing = sorted(set(rows) - set(got))[:3]
        raise InstallError(
            f"package content does not match manifest (extra {extra}, missing {missing})"
        )
    for path, row in rows.items():
        member = got[path]
        if row["kind"] != member.kind:
            raise InstallError(f"{path}: kind differs from manifest")
        # mode must match (including setuid/setgid): otherwise flipping a
        # permission bit (e.g. dropping setuid) leaves sha256 unchanged yet
        # escapes manifest validation (t0004 section 11 gap 1).
        if member.kind != "symlink" and int(row["mode"]) & 0o7777 != member.mode & 0o7777:
            raise InstallError(
                f"{path}: mode differs from manifest "
                f"(manifest {int(row['mode']) & 0o7777:04o}, "
                f"package {member.mode & 0o7777:04o})"
            )
        if member.kind == "file" and row.get("sha256") != member.sha256:
            raise InstallError(f"{path}: content digest differs from manifest")
        if member.kind == "symlink" and row.get("link") != member.linkname:
            raise InstallError(f"{path}: link target differs from manifest")


# --------------------------------------------------------------------------
# Conflict pre-check
# --------------------------------------------------------------------------
def _owners(paths: Paths, exclude: str) -> dict[str, str]:
    owners: dict[str, str] = {}
    try:
        names = sorted(os.listdir(paths.files_dir))
    except FileNotFoundError:
        return owners
    for name in names:
        if name == exclude:
            continue
        try:
            with open(os.path.join(paths.files_dir, name), encoding="utf-8") as fh:
                for line in fh:
                    rel = line.strip()
                    if rel and not rel.endswith("/"):
                        owners.setdefault(rel, name)
        except OSError:
            continue
    return owners


def _same(full: str, row: dict[str, Any]) -> bool:
    if not os.path.lexists(full):
        return False
    if row["kind"] == "symlink":
        return os.path.islink(full) and os.readlink(full) == row.get("link")
    if os.path.islink(full) or not os.path.isfile(full):
        return False
    return sha256_file_or_none(full) == row.get("sha256")


def _same_mode(full: str, member: Member) -> bool:
    """Content already identical: mode must match too before noop is allowed.
    Symlinks do not carry modes."""
    if member.kind == "symlink":
        return True
    try:
        return stat.S_IMODE(os.lstat(full).st_mode) == int(member.mode)
    except OSError:
        return False


def build_plan(
    paths: Paths,
    doc: dict[str, Any],
    members: list[Member],
    *,
    old_entry: dict[str, Any] | None,
    ask: Ask | None,
    dry_run: bool,
    progress: bool = False,
) -> Plan:
    plan = Plan(name=doc["name"], version=doc["version"])
    owners = _owners(paths, doc["name"])
    rows = {row["path"]: row for row in doc["files"]}
    plan_prog = Progress(len(members), "plan", enabled=progress)
    for member in members:
        plan_prog.tick()
        full = os.path.join(paths.root, member.path)
        if member.kind == "dir":
            if os.path.lexists(full):
                if not os.path.isdir(full):
                    raise ConflictError(f"{member.path}: target occupied by a non-directory")
                plan.items.append(Item(member.path, "noop"))
            else:
                plan.items.append(Item(member.path, "create_dir", member))
            continue
        owner = owners.get(member.path)
        if owner is not None:
            raise ConflictError(f"{member.path}: already owned by package {owner}")
        row = rows[member.path]
        if os.path.isdir(full) and not os.path.islink(full):
            raise ConflictError(f"{member.path}: target is a directory, cannot write a file")
        if not os.path.lexists(full):
            plan.items.append(Item(member.path, "create", member))
            continue
        if (os.path.islink(full) or not os.path.isdir(full)) and _same(full, row):
            if member.path.startswith("etc/"):
                plan.items.append(Item(member.path, "noop", member, "same content"))
            elif _same_mode(full, member):
                plan.items.append(
                    Item(member.path, "noop", member, "same content and mode, registering ownership")
                )
            else:
                plan.items.append(
                    Item(member.path, "replace", member, "same content, different mode")
                )
            continue
        if member.path.startswith("etc/"):
            old = _describe(full)
            new = _describe_row(row)
            if dry_run:
                plan.decisions.append({"path": member.path, "action": "ask", "old": old, "new": new})
                plan.items.append(Item(member.path, "keep", member, "awaiting user confirmation"))
                continue
            if ask is None:
                plan.decisions.append({"path": member.path, "action": "keep", "old": old, "new": new})
                plan.warnings.append(f"{member.path}: non-interactive, keeping existing config")
                plan.items.append(Item(member.path, "keep", member, "kept (non-interactive)"))
                continue
            choice = ask(member.path, old, new)
            plan.decisions.append({"path": member.path, "action": choice, "old": old, "new": new})
            if choice == "abort":
                raise UsageError(f"aborted by user: {member.path}")
            if choice == "keep":
                plan.items.append(Item(member.path, "keep", member, "user kept existing config"))
            else:
                plan.items.append(Item(member.path, "replace", member, "user confirmed overwrite", user_etc=True))
            continue
        plan.items.append(Item(member.path, "replace", member))

    plan_prog.close()
    _plan_orphans(paths, plan, members, old_entry)
    plan.items.sort(key=lambda item: (0 if item.act == "create_dir" else 1, item.path))
    return plan


def _plan_orphans(
    paths: Paths,
    plan: Plan,
    members: list[Member],
    old_entry: dict[str, Any] | None,
) -> None:
    if not old_entry:
        return
    fresh = {member.path for member in members}
    for row in old_entry.get("files") or []:
        path = row.get("path")
        if not path or row.get("kind") == "dir" or path in fresh:
            continue
        if path.startswith("etc/"):
            plan.warnings.append(f"{path}: /etc orphan kept (config belongs to the user)")
            continue
        full = os.path.join(paths.root, path)
        if not os.path.lexists(full):
            continue
        if _same(full, row):
            plan.items.append(Item(path, "delete", reason="upgrade orphan"))
        else:
            plan.warnings.append(f"{path}: orphan has been modified, kept")


def _describe(full: str) -> str:
    if os.path.islink(full):
        return f"link -> {os.readlink(full)}"
    try:
        size = os.path.getsize(full)
        digest = sha256_file_or_none(full) or "-"
    except OSError:
        return "unreadable"
    return f"{size}B {digest}"


def _describe_row(row: dict[str, Any]) -> str:
    if row["kind"] == "symlink":
        return f"link -> {row.get('link')}"
    return f"{row.get('size', 0)}B {row.get('sha256') or '-'}"


# --------------------------------------------------------------------------
# Transaction execution
# --------------------------------------------------------------------------
def _backup(paths: Paths, txn: str, rel: str) -> str | None:
    src = os.path.join(paths.root, rel)
    if not os.path.lexists(src):
        return None
    target = os.path.join(paths.backup_dir, txn, rel)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if os.path.islink(src):
        if os.path.lexists(target):
            os.unlink(target)
        os.symlink(os.readlink(src), target)
    elif os.path.isfile(src):
        atomic_copy(src, target, mode=stat.S_IMODE(os.stat(src).st_mode))
    else:
        return None
    return os.path.relpath(target, paths.lib)


def _restore(paths: Paths, backup_rel: str, full: str) -> None:
    src = os.path.join(paths.lib, backup_rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    if os.path.islink(src):
        if os.path.lexists(full):
            os.unlink(full)
        os.symlink(os.readlink(src), full)
    else:
        atomic_copy(src, full, mode=stat.S_IMODE(os.stat(src).st_mode))


def _place(member: Member, full: str) -> None:
    os.makedirs(os.path.dirname(full) or ".", exist_ok=True)
    if member.kind == "symlink":
        tmp = f"{full}.yuer-tmp"
        if os.path.lexists(tmp):
            os.unlink(tmp)
        os.symlink(member.linkname, tmp)
        os.replace(tmp, full)
    else:
        if member.source is None:
            raise InstallError(f"{member.path}: missing source file")
        tmp = f"{full}.yuer-tmp"
        atomic_copy(member.source, tmp, mode=member.mode)
        if member.sha256 and sha256_file_or_none(tmp) != member.sha256:
            os.unlink(tmp)
            raise InstallError(f"{member.path}: content was replaced before install")
        os.replace(tmp, full)
        os.chmod(full, member.mode)


def _old_path(full: str) -> str:
    index = 1
    while os.path.lexists(f"{full}.old.{index}"):
        index += 1
    return f"{full}.old.{index}"


def _journal(journal: Journal, txn: str, item: Item, act: str, *, backup: str | None = None, pre: str | None = None, reason: str | None = None) -> int:
    row = journal.intent(
        txn, act, item.path,
        backup=backup, pre=pre, reason=reason or item.reason or None,
    )
    return int(row["seq"])


def execute(
    paths: Paths,
    plan: Plan,
    doc: dict[str, Any],
    *,
    manifest_raw: bytes,
    argv: list[str],
    progress: bool = False,
) -> dict[str, Any]:
    journal = Journal(paths)
    txn = new_txn_id(paths, "install", plan.name)
    audit = Audit(paths)
    state = Transaction.new(paths, txn, "install", argv)
    state.save()
    audit.append(
        txn, "install", phase="begin",
        reason=f"install {plan.name} {plan.version}",
        source=[{"package": plan.name, "version": plan.version}],
    )
    old_entry = _db(paths).get("packages", {}).get(plan.name)
    old_text = _read_ledger_text(paths, plan.name)
    exclude = {item.path for item in plan.items if item.act == "keep"}
    placed = 0
    prog = Progress(len(plan.items), "install", enabled=progress)
    try:
        for item in plan.items:
            prog.tick()
            full = os.path.join(paths.root, item.path)
            if item.act == "noop":
                continue
            if item.act == "create_dir":
                seq = _journal(journal, txn, item, "create")
                os.makedirs(full, exist_ok=True)
                journal.done(txn, seq, None)
                placed += 1
            elif item.act in ("create", "replace"):
                if item.member is None:
                    raise InstallError(f"{item.path}: missing member")
                if item.act == "replace":
                    pre = sha256_file_or_none(full)
                    backup = _backup(paths, txn, item.path)
                    if backup is None:
                        raise InstallError(f"{item.path}: overwrite required but backup failed")
                    if item.user_etc:
                        old = _old_path(full)
                        oldrel = os.path.relpath(old, paths.root)
                        seq = _journal(journal, txn, Item(oldrel, "create"), "create", reason="etc backup")
                        _copy_entry(full, old)
                        journal.done(txn, seq, None)
                    seq = _journal(journal, txn, item, "replace", backup=backup, pre=pre)
                    _place(item.member, full)
                    journal.done(txn, seq, sha256_file_or_none(full))
                else:
                    seq = _journal(journal, txn, item, "create")
                    _place(item.member, full)
                    journal.done(txn, seq, sha256_file_or_none(full))
                placed += 1
            elif item.act == "delete":
                pre = sha256_file_or_none(full)
                backup = _backup(paths, txn, item.path)
                seq = _journal(journal, txn, item, "delete", backup=backup, pre=pre)
                if os.path.lexists(full):
                    os.unlink(full)
                journal.done(txn, seq, None)
                placed += 1
            elif item.act == "keep":
                journal.intent(txn, "keep", item.path, reason=item.reason or "keep")
        files_path, manifest_path = _write_ledger(paths, plan.name, doc, exclude)
        _write_archive(paths, plan.name, manifest_raw)
        entry = _entry(paths, plan.name, doc, txn, files_path, manifest_path, exclude)
        owners = _owners(paths, plan.name)
        findings = verify_artifacts(
            paths,
            key=plan.name,
            # Library subtree: yuer targets LFS, shared libraries live in
            # /usr/lib (not the package prefix "/"). Passing prefix="/" used
            # to skip the V14 loader check unconditionally (fixed in t0002 S3).
            install_root="/usr",
            entry=entry,
            manifest_rows=_legacy_rows(doc, exclude),
            symlinks={
                row["path"]: row["link"]
                for row in doc["files"]
                if row["kind"] == "symlink" and row["path"] not in exclude
            },
            owner_of=owners.get,
        )
        errors = [finding for finding in findings if finding.level == E]
        if errors:
            raise VerifyFailed("post-install verification failed: " + "; ".join(f.render() for f in errors[:6]))
        db = _db(paths)
        db["packages"][plan.name] = entry
        _save_db(paths, db)
        prog.close()
        committed = audit.append(txn, "install", phase="commit", reason=f"{placed} items")
        db = _db(paths)
        db["audit_head"] = committed["hash"]
        _save_db(paths, db)
        state.commit()
        return {
            "txn": txn,
            "name": plan.name,
            "version": plan.version,
            "actions": plan.counts,
            "warnings": plan.warnings + [f.render() for f in findings if f.level != E],
        }
    except BaseException:
        _rollback(paths, journal, txn)
        # Rollback may have deleted libraries already recorded in ld.so.cache;
        # refresh the cache to drop ghost entries (t0002 S3).
        refresh_loader(paths, "/usr")
        _restore_ledger_text(paths, plan.name, old_text)
        _restore_entry(paths, plan.name, old_entry)
        aborted = audit.append(txn, "install", phase="abort", reason="rollback after failure")
        db = _db(paths)
        db["audit_head"] = aborted["hash"]
        _save_db(paths, db)
        state.abort()
        raise


def scan_stage(stage: str) -> list[Member]:
    return inspect_tree(stage)


def _ledger_files(paths: Paths, name: str) -> tuple[tuple[str, str], ...]:
    """The three ledger files rolled back with the transaction: file list,
    text manifest, and package manifest archive."""
    return (
        ("files", os.path.join(paths.files_dir, name)),
        ("manifest", os.path.join(paths.manifest_dir, name)),
        ("manifests", os.path.join(paths.manifests_dir, f"{name}.json")),
    )


def _read_ledger_text(paths: Paths, name: str) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for label, target in _ledger_files(paths, name):
        try:
            with open(target, encoding="utf-8") as fh:
                out[label] = fh.read()
        except FileNotFoundError:
            out[label] = None
    return out


def _restore_ledger_text(paths: Paths, name: str, old: dict[str, str | None]) -> None:
    for label, target in _ledger_files(paths, name):
        text = old.get(label)
        if text is None:
            try:
                os.unlink(target)
            except FileNotFoundError:
                pass
        else:
            atomic_write_text(target, text, mode=0o644)


def _write_archive(paths: Paths, name: str, raw: bytes) -> str:
    """Archive the package's ``manifest.json`` verbatim (the credential of
    ledger v2)."""
    path = os.path.join(paths.manifests_dir, f"{name}.json")
    atomic_write_text(path, raw.decode("utf-8"), mode=0o644)
    return path


def _copy_entry(src: str, dst: str) -> None:
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if os.path.islink(src):
        os.symlink(os.readlink(src), dst)
    else:
        atomic_copy(src, dst, mode=stat.S_IMODE(os.stat(src).st_mode))


def _rollback(paths: Paths, journal: Journal, txn: str) -> list[str]:
    problems: list[str] = []
    for row in reversed(journal.plan(txn)):
        if row.get("_state") == "undone":
            continue
        act = str(row.get("act"))
        rel = str(row.get("path"))
        full = os.path.join(paths.root, rel)
        seq = int(row["seq"])
        if act == "create":
            _undo_create(full, row.get("sha256"))
        elif act in ("replace", "delete"):
            backup = row.get("backup")
            if not backup:
                problems.append(f"{rel}: no backup, cannot undo {act}")
                continue
            try:
                _restore(paths, str(backup), full)
            except OSError as exc:
                problems.append(f"{rel}: restore failed ({exc})")
                continue
        journal.undone(txn, seq, "rolled-back")
    return problems


def _undo_create(full: str, want: str | None) -> None:
    if not os.path.lexists(full):
        return
    if os.path.isdir(full) and not os.path.islink(full):
        try:
            os.rmdir(full)
        except OSError:
            return
        return
    if os.path.islink(full):
        os.unlink(full)
        return
    actual = sha256_file_or_none(full)
    if want and actual and actual != want:
        return
    os.unlink(full)


def _effective(doc: dict[str, Any], exclude: set[str]) -> list[dict[str, Any]]:
    return [row for row in doc["files"] if row["path"] not in exclude]


def _write_ledger(
    paths: Paths, name: str, doc: dict[str, Any], exclude: set[str]
) -> tuple[str, str]:
    lines = [
        row["path"] + ("/" if row["kind"] == "dir" else "")
        for row in _effective(doc, exclude)
    ]
    files_path = os.path.join(paths.files_dir, name)
    atomic_write_text(files_path, "\n".join(sorted(lines)) + "\n", mode=0o644)
    rows = [row for row in _effective(doc, exclude) if row["kind"] != "dir"]
    text = [MANIFEST_HEADER, "path\tsha256\tmode\towner\tgroup\tsize"]
    for row in sorted(rows, key=lambda item: item["path"]):
        text.append(
            "\t".join(
                [
                    row["path"],
                    str(row.get("sha256") or "-"),
                    f"{int(row['mode']):04o}",
                    "0",
                    "0",
                    str(row.get("size", 0)),
                ]
            )
        )
    manifest_path = os.path.join(paths.manifest_dir, name)
    atomic_write_text(manifest_path, "\n".join(text) + "\n", mode=0o644)
    return files_path, manifest_path


def _entry(
    paths: Paths,
    name: str,
    doc: dict[str, Any],
    txn: str,
    files_path: str,
    manifest_path: str,
    exclude: set[str],
) -> dict[str, Any]:
    """Ledger v2 entry: install facts plus the package's verbatim credential
    only (no class/depends/hooks semantics)."""
    effective = _effective(doc, exclude)
    archive_path = os.path.join(paths.manifests_dir, f"{name}.json")
    return {
        "name": name,
        "version": doc["version"],
        "release": doc.get("release", 1),
        "arch": doc.get("arch"),
        "prefix": doc.get("prefix", "/"),
        "installed_at": mf.now_utc(),
        "txn": txn,
        "files_count": len(effective),
        "files_digest": sha256_file(files_path),
        "manifest_digest": sha256_file(manifest_path),
        # Digest of the package manifest.json archived at install time
        # (credential; read back for hooks on removal).
        "manifest": sha256_file(archive_path),
        "files": [
            {
                "path": row["path"],
                "kind": row["kind"],
                "sha256": row.get("sha256"),
                "link": row.get("link"),
                "mode": row.get("mode"),
                # t0003: suid/sgid declarations must be persisted in the ledger,
                # otherwise reinstall/upgrade makes V8 misjudge legitimate
                # su/passwd/unix_chkpwd as tampering.
                **({"suid": True} if row.get("suid") else {}),
                **({"sgid": True} if row.get("sgid") else {}),
            }
            for row in effective
        ],
    }


def check_depends(paths: Paths, doc: dict[str, Any]) -> None:
    """Dependency check (t0004 section 2.2): unsatisfied ``required`` -> E
    and the install is rejected; ``optional`` -> W.

    0.2.0 only inspects the current ledger: no recursive solving, no auto
    install (that is M3's job).
    """
    from .core import version as versionlib

    depends = doc.get("depends") or {}
    installed = _db(paths).get("packages") or {}
    # Ledger keys use the package's canonical name (e.g. "Linux-PAM"), while
    # dependency declarations may be normalized to lowercase by pack-deps.
    # Match case-insensitively; the ledger still holds the canonical spelling.
    by_lower = {str(key).lower(): value for key, value in installed.items()}
    missing: list[str] = []
    mismatch: list[str] = []
    for spec in depends.get("required") or []:
        name, op, want = versionlib.parse(spec)
        entry = by_lower.get(name.lower())
        if entry is None:
            missing.append(spec)
        elif op and not versionlib.satisfies(str(entry.get("version", "")), op, want):
            mismatch.append(f"{name} {entry.get('version')} does not satisfy {op}{want}")
    if missing or mismatch:
        details = []
        if missing:
            details.append("missing: " + ", ".join(sorted(missing)))
        if mismatch:
            details.append("version mismatch: " + ", ".join(sorted(mismatch)))
        raise InstallError(
            f"required dependencies of {doc.get('name')} not satisfied ({'; '.join(details)})"
        )


def optional_depends_warnings(paths: Paths, doc: dict[str, Any]) -> list[str]:
    """Unsatisfied ``depends.optional`` -> W (features may be limited), never
    blocks the install."""
    from .core import version as versionlib

    warnings: list[str] = []
    depends = doc.get("depends") or {}
    installed = _db(paths).get("packages") or {}
    by_lower = {str(key).lower(): value for key, value in installed.items()}
    for spec in depends.get("optional") or []:
        name, op, want = versionlib.parse(spec)
        entry = by_lower.get(name.lower())
        if entry is None:
            warnings.append(f"optional dependency not installed: {spec} (features may be limited)")
        elif op and not versionlib.satisfies(str(entry.get("version", "")), op, want):
            warnings.append(
                f"optional dependency version mismatch: {name} {entry.get('version')} (features may be limited)"
            )
    return warnings


def _legacy_rows(doc: dict[str, Any], exclude: set[str]) -> list[dict[str, Any]]:
    """Convert to the rows verify uses (directories excluded). ``suid``/``sgid``
    let V8 judge the declarations."""
    return [
        {
            "path": row["path"],
            "sha256": str(row.get("sha256") or "-"),
            "mode": f"{int(row.get('mode', 0)):04o}",
            "owner": "0",
            "group": "0",
            "size": str(row.get("size", 0)),
            "suid": bool(row.get("suid")),
            "sgid": bool(row.get("sgid")),
        }
        for row in _effective(doc, exclude)
        if row["kind"] != "dir"
    ]


def _drop_ledger(paths: Paths, name: str) -> None:
    for _label, target in _ledger_files(paths, name):
        try:
            os.unlink(target)
        except FileNotFoundError:
            pass


def _restore_entry(paths: Paths, name: str, entry: dict[str, Any] | None) -> None:
    db = _db(paths)
    if entry is None:
        db["packages"].pop(name, None)
    else:
        db["packages"][name] = entry
    _save_db(paths, db)


# --------------------------------------------------------------------------
# Hook checks / actions (t0008; interactive I/Y/N prompt in t0009)
# --------------------------------------------------------------------------
# (phase, package, failed_checks, script, script_text, allow_run) -> choice
ScriptPrompt = Callable[[str, str, list[str], "str | None", "str | None", bool], str]


def _read_stage_script(stage: str, rel: str) -> str | None:
    try:
        with open(os.path.join(stage, rel), encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def _read_root_script(paths: Paths, rel: str) -> str | None:
    try:
        with open(
            os.path.join(paths.root, rel), encoding="utf-8", errors="replace"
        ) as fh:
            return fh.read()
    except OSError:
        return None


HOOK_SCRIPT_TIMEOUT = 300.0


def _run_script(
    script_path: str,
    timeout: float = HOOK_SCRIPT_TIMEOUT,
    label: str | None = None,
) -> tuple[bool, str]:
    """Run ``/bin/sh <script>`` and stream its output live to stderr.

    Output is forwarded chunk by chunk (unbuffered, so ``echo -n`` progress
    lines show up too); the last non-empty line is kept for the error message.
    On timeout the script is killed; on Ctrl-C it is killed and the
    ``KeyboardInterrupt`` propagates. ``label`` is what gets announced before
    running (defaults to ``script_path``; the temporary stage path is hidden).
    """
    print(f"running {label or script_path} ...", file=sys.stderr, flush=True)
    try:
        proc = subprocess.Popen(
            ["/bin/sh", script_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
    except OSError as exc:
        return False, str(exc)
    last: list[str] = []
    partial = b""

    def _pump() -> None:
        nonlocal partial
        assert proc.stdout is not None
        while True:
            chunk = proc.stdout.read(4096)
            if not chunk:
                break
            sys.stderr.write(chunk.decode("utf-8", "replace"))
            sys.stderr.flush()
            data = partial + chunk
            lines = data.replace(b"\r", b"\n").split(b"\n")
            partial = lines.pop()
            for line in lines:
                text = line.decode("utf-8", "replace").strip()
                if text:
                    last.append(text[-200:])
        text = partial.decode("utf-8", "replace").strip()
        if text:
            last.append(text[-200:])

    reader = threading.Thread(target=_pump, daemon=True)
    reader.start()
    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        reader.join(timeout=1)
        return False, f"timed out after {timeout:g}s"
    except BaseException:
        proc.kill()
        proc.wait()
        raise
    reader.join(timeout=1)
    if code != 0:
        tail = last[-1] if last else ""
        return False, f"exit {code}" + (f": {tail}" if tail else "")
    return True, ""


def _run_hook_script(
    paths: Paths, script_path: str, label: str | None = None
) -> tuple[bool, str]:
    """Run a package script after the user explicitly chose ``Y`` (run)."""
    if paths.root != "/":
        return False, "--root is not / (script execution disabled)"
    return _run_script(script_path, label=label)


def _check_entries(doc: dict[str, Any], phase: str) -> list[str]:
    entries = (doc.get("hooks") or {}).get(phase) or []
    return [entry for entry in entries if isinstance(entry, str)]


def preinstall_checks(
    paths: Paths,
    doc: dict[str, Any],
    stage: str,
    prompt: ScriptPrompt | None = None,
) -> list[str]:
    """Evaluate ``hooks.preinstall`` checks before anything is written.

    A prompt is raised when a check fails, or when the phase has no checks but
    the package ships ``usr/share/yuer/actions/<pkg>/preinstall.sh``. Without a
    prompt callback (non-interactive, dry-run) this raises
    :class:`PreconditionError`. Returns warnings (e.g. ignored script).
    """
    warnings: list[str] = []
    entries = _check_entries(doc, "preinstall")
    has_checks = any(hookdefs.is_check(entry) for entry in entries)
    failures = triggers.evaluate(paths, entries, "preinstall")
    pkg = str(doc.get("name") or "")
    rel = triggers.script_path(pkg, "preinstall")
    stage_path = os.path.join(stage, rel)
    has_script = os.path.isfile(stage_path)
    need_prompt = (has_checks and bool(failures)) or (not has_checks and has_script)
    if not need_prompt:
        return warnings
    text = _read_stage_script(stage, rel) if has_script else None
    if not has_script or prompt is None:
        raise PreconditionError(
            f"preinstall check failed for {pkg}: "
            + (", ".join(failures) if failures else f"script required ({rel})"),
            package=pkg,
            phase="preinstall",
            checks=failures,
            script=rel if has_script else None,
            script_text=text,
        )
    allow_run = paths.root == "/"
    choice = prompt("preinstall", pkg, failures, rel, text, allow_run)
    if choice == "ignore":
        warnings.append(f"preinstall script ignored by user: {pkg} ({rel})")
        return warnings
    if choice == "run":
        ok, message = _run_hook_script(paths, stage_path, label=rel)
        if not ok:
            raise InstallError(f"preinstall script failed for {pkg}: {message} ({rel})")
        remaining = triggers.evaluate(paths, entries, "preinstall")
        if remaining:
            raise PreconditionError(
                f"preinstall script did not satisfy checks for {pkg}: "
                + ", ".join(remaining),
                package=pkg,
                phase="preinstall",
                checks=remaining,
                script=rel,
                script_text=text,
                prompted=True,
            )
        return warnings
    # abort (default)
    raise PreconditionError(
        f"preinstall aborted by user: {pkg}",
        package=pkg,
        phase="preinstall",
        checks=failures,
        script=rel,
        script_text=text,
        prompted=True,
    )


def postinstall_checks(
    paths: Paths,
    doc: dict[str, Any],
    prompt: ScriptPrompt | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Post-install checks/script: returns ``(actions_required, warnings)``.

    With a prompt callback the user chooses I/Y; without one the unmet checks
    are returned as ``actions_required`` (printed by the CLI).
    """
    warnings: list[str] = []
    entries = _check_entries(doc, "postinstall")
    has_checks = any(hookdefs.is_check(entry) for entry in entries)
    failures = triggers.evaluate(paths, entries, "postinstall")
    pkg = str(doc.get("name") or "")
    rel = triggers.script_path(pkg, "postinstall")
    full = os.path.join(paths.root, rel)
    has_script = os.path.isfile(full)
    need_prompt = (has_checks and bool(failures)) or (not has_checks and has_script)
    if not need_prompt:
        return [], warnings
    script = rel if has_script else None
    required = [{"phase": "postinstall", "checks": failures, "script": script}]
    if not has_script or prompt is None:
        return required, warnings
    text = _read_root_script(paths, rel)
    allow_run = paths.root == "/"
    choice = prompt("postinstall", pkg, failures, rel, text, allow_run)
    if choice == "run":
        ok, message = _run_hook_script(paths, full, label=rel)
        if ok:
            return [], warnings
        warnings.append(f"postinstall script failed for {pkg}: {message} ({rel})")
        return required, warnings
    warnings.append(f"postinstall script ignored by user: {pkg} ({rel})")
    return [], warnings


def preinstall_precheck(
    paths: Paths, package: str, prompt: ScriptPrompt | None = None
) -> list[str]:
    """Load a package only for its preinstall checks (multi-package flows)."""
    doc, _members, stage, _ext, _raw = load_package(package)
    try:
        return preinstall_checks(paths, doc, stage, prompt)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


# --------------------------------------------------------------------------
# Public entry points
# --------------------------------------------------------------------------
def install(
    paths: Paths,
    package: str,
    *,
    yes: bool = False,
    dry_run: bool = False,
    ask: Ask | None = None,
    argv: list[str] | None = None,
    progress: bool = False,
    script_prompt: ScriptPrompt | None = None,
    preinstall_checked: bool = False,
) -> dict[str, Any]:
    doc, members, stage, _ext, manifest_raw = load_package(package, progress=progress)
    try:
        check_depends(paths, doc)
        pre_warnings: list[str] = []
        if not preinstall_checked:
            pre_warnings = preinstall_checks(
                paths, doc, stage, None if dry_run else script_prompt
            )
        db = _db(paths)
        old_entry = db.get("packages", {}).get(doc["name"])
        plan = build_plan(
            paths, doc, members,
            old_entry=old_entry,
            ask=ask,
            dry_run=dry_run,
            progress=progress,
        )
        plan.warnings.extend(optional_depends_warnings(paths, doc))
        plan.warnings.extend(pre_warnings)
        if dry_run:
            return {
                "dry_run": True,
                "name": doc["name"],
                "version": doc["version"],
                "actions": plan.counts,
                # Which existing files would actually be touched (noop omitted):
                # these are the ones that matter for a running system.
                "changes": [
                    {"action": item.act, "path": item.path, "reason": item.reason}
                    for item in plan.items
                    if item.act in ("replace", "delete")
                ],
                "etc": plan.decisions,
                "warnings": plan.warnings,
            }
        ensure_ledger(paths)
        result = execute(
            paths, plan, doc, manifest_raw=manifest_raw, argv=argv or [],
            progress=progress,
        )
        action_warnings = hookrun.run_actions(paths, doc, "postinstall")
        required, post_warnings = postinstall_checks(paths, doc, script_prompt)
        result["warnings"] = (
            list(result.get("warnings") or []) + action_warnings + post_warnings
        )
        result["actions_required"] = required
        return result
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def remove(
    paths: Paths,
    name: str,
    *,
    argv: list[str] | None = None,
    script_prompt: ScriptPrompt | None = None,
) -> dict[str, Any]:
    db = _db(paths)
    entry = (db.get("packages") or {}).get(name)
    if entry is None:
        raise NotInstalled(f"{name} is not installed")
    warnings = reverse_dependency_warnings(paths, name)
    archived = _archived_manifest(paths, name)
    if archived is not None:
        warnings.extend(hookrun.run_actions(paths, archived, "preremove"))
    pre_rel = triggers.script_path(name, "preremove")
    pre_path = os.path.join(paths.root, pre_rel)
    if os.path.isfile(pre_path):
        pre_text = _read_root_script(paths, pre_rel)
        if script_prompt is None:
            raise PreconditionError(
                f"preremove script required for {name}",
                package=name,
                phase="preremove",
                checks=[],
                script=pre_rel,
                script_text=pre_text,
            )
        choice = script_prompt(
            "preremove", name, [], pre_rel, pre_text, paths.root == "/"
        )
        if choice == "abort":
            raise UsageError(f"removal of {name} aborted by user at preremove")
        if choice == "run":
            ok, message = _run_hook_script(paths, pre_path, label=pre_rel)
            if not ok:
                warnings.append(
                    f"preremove script failed for {name}: {message} ({pre_rel})"
                )
        else:
            warnings.append(f"preremove script ignored by user: {name} ({pre_rel})")
    journal = Journal(paths)
    audit = Audit(paths)
    txn = new_txn_id(paths, "remove", name)
    state = Transaction.new(paths, txn, "remove", argv or [])
    state.save()
    audit.append(txn, "remove", phase="begin", reason=f"remove {name}")
    files = [row for row in entry.get("files") or [] if row.get("kind") != "dir"]
    dirs = [row for row in entry.get("files") or [] if row.get("kind") == "dir"]
    kept: list[str] = []
    freed = 0
    try:
        for row in reversed(files):
            path = str(row.get("path"))
            if path.startswith("etc/"):
                kept.append(path)
                continue
            full = os.path.join(paths.root, path)
            if not os.path.lexists(full):
                continue
            if not _same(full, row):
                kept.append(path)
                continue
            pre = sha256_file_or_none(full)
            backup = _backup(paths, txn, path)
            item = Item(path, "delete", reason="remove")
            seq = _journal(journal, txn, item, "delete", backup=backup, pre=pre)
            os.unlink(full)
            journal.done(txn, seq, None)
            freed += 1
        for row in sorted(dirs, key=lambda item: str(item.get("path")).count("/"), reverse=True):
            full = os.path.join(paths.root, str(row.get("path")))
            try:
                os.rmdir(full)
            except OSError:
                pass
        _drop_ledger(paths, name)
        db = _db(paths)
        db["packages"].pop(name, None)
        _save_db(paths, db)
        committed = audit.append(txn, "remove", phase="commit", reason=f"deleted {freed} files")
        db = _db(paths)
        db["audit_head"] = committed["hash"]
        _save_db(paths, db)
        state.commit()
        return {
            "txn": txn,
            "name": name,
            "deleted": freed,
            "kept": kept,
            "warnings": warnings,
        }
    except BaseException:
        _rollback(paths, journal, txn)
        audit.append(txn, "remove", phase="abort", reason="rollback after failure")
        state.abort()
        raise


def _archived_manifest(paths: Paths, name: str) -> dict[str, Any] | None:
    """Read the verbatim manifest.json archived at install time (credential)."""
    try:
        with open(
            os.path.join(paths.manifests_dir, f"{name}.json"),
            encoding="utf-8",
        ) as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _archive_description(paths: Paths, name: str) -> str:
    """Read the description from the archived manifest (ledger v2 stores no
    semantics); empty when absent."""
    doc = _archived_manifest(paths, name)
    if doc is None:
        return ""
    return str(doc.get("description") or "")


def reverse_dependency_warnings(paths: Paths, name: str) -> list[str]:
    """Warn (never block) when other installed packages depend on ``name``.

    The ledger v2 stores no dependency edges; the archived manifests are the
    credential we scan instead (case-insensitive, same rule as
    :func:`check_depends`).
    """
    from .core import version as versionlib

    target = name.lower()
    required: list[str] = []
    optional: list[str] = []
    db = _db(paths)
    for other in sorted(db.get("packages") or {}):
        if other == name:
            continue
        manifest_path = os.path.join(paths.manifests_dir, f"{other}.json")
        try:
            with open(manifest_path, encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError):
            continue
        if not isinstance(doc, dict):
            continue
        depends = doc.get("depends") if isinstance(doc.get("depends"), dict) else {}
        for kind, bucket in (("required", required), ("optional", optional)):
            for spec in depends.get(kind) or []:
                if not isinstance(spec, str):
                    continue
                dep_name, _op, _want = versionlib.parse(spec)
                if dep_name.lower() == target:
                    bucket.append(f"{other} ({spec})")
    warnings: list[str] = []
    if required:
        warnings.append(
            f"removing {name}, but these packages require it: " + ", ".join(required)
        )
    if optional:
        warnings.append(
            f"removing {name}, but these packages use it optionally: "
            + ", ".join(optional)
        )
    return warnings


def listing(paths: Paths, pattern: str = "") -> list[dict[str, Any]]:
    db = _db(paths)
    rows = []
    for name in sorted(db.get("packages") or {}):
        if pattern and not fnmatch.fnmatch(name, pattern) and pattern not in name:
            continue
        entry = db["packages"][name]
        rows.append(
            {
                "name": name,
                "version": entry.get("version"),
                "files_count": entry.get("files_count"),
                "installed_at": entry.get("installed_at"),
                "description": _archive_description(paths, name),
            }
        )
    return rows
