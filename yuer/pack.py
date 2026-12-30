"""Pack: staging tree -> ``.chun`` (tar.xz, ``manifest.json`` + ``data/``).

Writes xz via the standard library ``tarfile``, equivalent to ``tar -cJpf`` and
**never follows symlinks** (there is no ``-h`` effect); ownership is normalized
to ``root:root``, setuid/setgid has already been stripped by the tree security
check. With ``SOURCE_DATE_EPOCH`` set, mtimes / created_at are pinned and the
output is reproducible.

``strip`` runs first (see :mod:`yuer.strip`): ELF goes through
``strip --strip-unneeded`` while keeping ``.dbg``, and libtool ``.la`` files are
removed. This step **must** happen before the manifest hashes are computed,
otherwise the digests recorded in the ledger will not match what actually lands
on disk. Disable with ``--no-strip``.
"""

from __future__ import annotations

import os
import re
import stat
import tarfile
import tempfile
from typing import Any, Iterable

from . import strip as stripper
from .core import chunfile
from .core import ext as extlib
from .core import manifest as mf
from .core.progress import Progress
from .core.tree import Member, TreeSecurityError, inspect as inspect_tree

PACKAGE_SUFFIX = ".chun"


class PackError(RuntimeError):
    """The staging tree cannot be packed."""


def package_filename(name: str, version: str, release: int, arch: str) -> str:
    return f"{name}-{version}-{release}.{arch}{PACKAGE_SUFFIX}"


def releases_in_out(out_dir: str, name: str, version: str) -> list[int]:
    """Release numbers of ``(name, version)`` already sitting in ``out_dir``.

    Matches the :func:`package_filename` layout and returns the parsed release
    numbers (empty when the directory does not exist).
    """
    if not os.path.isdir(out_dir):
        return []
    pattern = re.compile(
        rf"^{re.escape(name)}-{re.escape(version)}-(\d+)\.[^.]+"
        rf"{re.escape(PACKAGE_SUFFIX)}$"
    )
    found: list[int] = []
    for entry in sorted(os.listdir(out_dir)):
        match = pattern.match(entry)
        if match:
            found.append(int(match.group(1)))
    return found


def auto_release(
    name: str,
    version: str,
    *,
    today: int,
    used: Iterable[int] = (),
) -> int:
    """Next ``YYMMDDNN`` release for ``(name, version)`` (t0014, default on).

    ``today`` is the local date as ``YYMMDD`` (e.g. ``261227``).  Only releases
    recorded **for today** count — numbers from other days are ignored, so the
    counter resets across days.  Returns ``today * 100 + NN`` where ``NN`` is
    one past the highest NN already used today (``01`` when nothing was packed
    today).

    ``used`` gathers release numbers from the output directory, the ledger and
    the cached repository index; the caller decides which sources to consult.
    """
    ymd = int(today)
    best = 0
    for raw in used:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value // 100 == ymd:
            nn = value % 100
            if nn > best:
                best = nn
    if best >= 99:
        raise PackError(
            f"release counter exhausted for {name} {version}: 99 packs today, "
            "pass --release explicitly"
        )
    return ymd * 100 + best + 1


def _epoch() -> int | None:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    return int(raw) if raw.isdigit() else None


def _meta_filter(epoch: int | None):
    def apply(ti: tarfile.TarInfo) -> tarfile.TarInfo:
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = "root"
        ti.mode = 0o644
        if epoch is not None:
            ti.mtime = epoch
        return ti

    return apply


def _filter(member: Member, epoch: int | None):
    def apply(ti: tarfile.TarInfo) -> tarfile.TarInfo:
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = "root"
        ti.mode = int(member.mode)
        if epoch is not None:
            ti.mtime = epoch
        return ti

    return apply


def _stage_ext(stage: str) -> bytes | None:
    """Read the optional ``ext.json`` at the staging root (raw bytes); ``None``
    when absent.

    It is not a system tree file: it is never landed, never enters the manifest
    or the ledger — it is carried into the package verbatim as an optional
    root-level tar member (see ``docs/chun-format-compat.md``).
    """
    path = os.path.join(stage, extlib.MEMBER_NAME)
    if not os.path.lexists(path):
        return None
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode):
        raise PackError(f"{extlib.MEMBER_NAME} must be a regular file at the staging root")
    if info.st_size > extlib.MAX_BYTES:
        raise PackError(
            f"{extlib.MEMBER_NAME} exceeds the {extlib.MAX_BYTES} byte limit"
        )
    try:
        with open(path, "rb") as handle:
            data = handle.read(extlib.MAX_BYTES + 1)
    except OSError as exc:
        raise PackError(f"{extlib.MEMBER_NAME} unreadable: {exc}") from None
    try:
        extlib.loads(data)
    except extlib.ExtError as exc:
        raise PackError(str(exc)) from None
    return data


def build_manifest(
    stage: str,
    *,
    name: str,
    version: str,
    release: int = 1,
    description: str = "",
    prefix: str = "/",
    arch: str | None = None,
    packager: str | None = None,
    class_: str = "",
    depends_required: Iterable[str] = (),
    depends_optional: Iterable[str] = (),
    hooks_postinstall: Iterable[str] = (),
    hooks_preremove: Iterable[str] = (),
    hooks_preinstall: Iterable[str] | None = None,
    source: dict[str, str] | None = None,
) -> tuple[list[Member], dict[str, Any]]:
    """Security check + policy check + manifest construction; writes nothing."""
    stage = os.path.abspath(stage)
    if not os.path.isdir(stage):
        raise PackError(f"staging tree missing or not a directory: {stage}")
    for label, value in (("name", name), ("version", version)):
        if not value or "/" in value or "\x00" in value or value in (".", ".."):
            raise PackError(f"illegal {label}: {value!r}")
    if class_ not in mf.CLASSES:
        raise PackError(
            f"class must be core or port (got {class_!r}); "
            "pack must pass --class explicitly"
        )
    ext_bytes = _stage_ext(stage)
    skip = (extlib.MEMBER_NAME,) if ext_bytes is not None else ()
    try:
        members = inspect_tree(stage, hashes=True, skip=skip)
    except TreeSecurityError as exc:
        raise PackError(f"staging tree validation failed: {exc}") from None
    if not members:
        raise PackError(f"staging tree is empty: {stage}")
    if not any(member.kind != "dir" for member in members):
        raise PackError(f"staging tree has only directories, no files: {stage}")
    # Shared generated files (the info index) never enter the manifest: their
    # correct content can only be computed on the system and is appended by the
    # postinstall hook after install (S2). Here they only help derive this
    # package's primary info files.
    members = [m for m in members if m.path not in mf.SHARED_GENERATED]
    # Runtime-derived bytecode caches never enter the package: their content is
    # rewritten on the interpreter's first import (mtime mismatch), so they
    # cannot serve as a stable digest — see mf.is_derived. The whole
    # __pycache__ directory is excluded as well.
    members = [m for m in members if not mf.is_derived(m.path)]
    info_files = sorted(
        m.path
        for m in members
        if m.path.startswith("usr/share/info/")
        and m.path.endswith(".info")
        and m.kind == "file"
    )
    if not members:
        raise PackError(f"staging tree is empty after excluding shared generated files: {stage}")
    try:
        doc = mf.build(
            members,
            info_files=info_files,
            name=name,
            version=version,
            release=release,
            prefix=prefix,
            arch=arch,
            description=description,
            packager=packager,
            class_=class_,
            depends_required=depends_required,
            depends_optional=depends_optional,
            hooks_postinstall=hooks_postinstall,
            hooks_preremove=hooks_preremove,
            hooks_preinstall=hooks_preinstall,
            source=source,
        )
    except mf.ManifestError as exc:
        raise PackError(str(exc)) from None
    return members, doc


def pack(
    stage: str,
    *,
    name: str,
    version: str,
    release: int = 1,
    description: str = "",
    prefix: str = "/",
    arch: str | None = None,
    packager: str | None = None,
    class_: str = "",
    depends_required: Iterable[str] = (),
    depends_optional: Iterable[str] = (),
    hooks_postinstall: Iterable[str] = (),
    hooks_preremove: Iterable[str] = (),
    hooks_preinstall: Iterable[str] | None = None,
    source: dict[str, str] | None = None,
    out_dir: str = ".",
    strip: bool = True,
    keep_debug: bool = False,
    report_out: list[stripper.StripReport | None] | None = None,
    progress: bool = False,
) -> str:
    """Produce a ``.chun`` and return its absolute path.

    ``strip`` is on by default (``YUER_NO_STRIP=1`` or the argument turn it
    off): the staging tree is processed in place first, then the manifest is
    computed, so the ledger digests match the actually installed content.
    ``report_out`` exists only so the CLI can display the statistics.
    """
    report = None
    if strip and os.environ.get("YUER_NO_STRIP", "").strip() not in ("1", "yes", "true"):
        try:
            report = stripper.process(stage, keep_debug=keep_debug, progress=progress)
        except (OSError, ValueError) as exc:
            raise PackError(f"pre-pack strip failed: {exc}") from None
    if report_out is not None:
        report_out.append(report)
    members, doc = build_manifest(
        stage,
        name=name,
        version=version,
        release=release,
        description=description,
        prefix=prefix,
        arch=arch,
        packager=packager,
        class_=class_,
        depends_required=depends_required,
        depends_optional=depends_optional,
        hooks_postinstall=hooks_postinstall,
        hooks_preremove=hooks_preremove,
        hooks_preinstall=hooks_preinstall,
        source=source,
    )
    out_dir = os.path.abspath(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    target = os.path.join(
        out_dir, package_filename(name, version, release, str(doc["arch"]))
    )
    epoch = _epoch()
    ext_bytes = _stage_ext(os.path.abspath(stage))
    with tempfile.TemporaryDirectory(prefix="yuer-pack-") as tmp:
        manifest_path = os.path.join(tmp, "manifest.json")
        mf.write(manifest_path, doc)
        # 8-byte magic + xz stream go into the same file: the reader validates
        # the magic first, then untars.
        with chunfile.create_archive(target) as archive:
            archive.add(
                manifest_path,
                arcname="manifest.json",
                recursive=False,
                filter=_meta_filter(epoch),
            )
            if ext_bytes is not None:
                ext_path = os.path.join(tmp, extlib.MEMBER_NAME)
                with open(ext_path, "wb") as handle:
                    handle.write(ext_bytes)
                archive.add(
                    ext_path,
                    arcname=extlib.MEMBER_NAME,
                    recursive=False,
                    filter=_meta_filter(epoch),
                )
            data = tarfile.TarInfo("data")
            data.type = tarfile.DIRTYPE
            data.mode = 0o755
            data.uid = data.gid = 0
            data.uname = data.gname = "root"
            data.mtime = epoch if epoch is not None else 0
            archive.addfile(data)
            prog = Progress(len(members), "pack", enabled=progress)
            for member in members:
                if member.source is None:
                    raise PackError(f"{member.path}: missing source path")
                archive.add(
                    member.source,
                    arcname=f"data/{member.path}",
                    recursive=False,
                    filter=_filter(member, epoch),
                )
                prog.tick()
            prog.close()
    return target
