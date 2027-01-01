"""Adapt a foreign distribution package (.deb) into a chunos stage tree.

``yuer adapt <file.deb>`` extracts the package under ``--work``, audits it
(layout / dependencies / private-library containment / maintainer scripts),
applies the safe automatic fixes and optionally packs the result with
:mod:`yuer.pack`.

Automatic fixes (skip with ``--no-fix``):

- delete package-owned global loader config files (``etc/ld.so.conf*``,
  ``etc/ld.so.preload`` — forbidden, and yuer.pack refuses them anyway);
- relocate private shared libraries that sit in global library directories
  (``usr/lib`` etc.) to ``opt/<pkg>/lib`` — only libraries referenced via
  ``DT_NEEDED`` by some ELF in the package (plugins are reported instead);
- add ``$ORIGIN``-relative ``DT_RUNPATH`` with ``patchelf`` for every ELF that
  references a bundled soname without resolving it inside its own tree (R1).

Scripts (only official-source packages are adapted; no statement-level
classification): a script with a forbidden or negative hit (other than the
auto-fixed Debian arguments) is **not** shipped and reported as a blocker.
Scripts passing the lists are copied to
``usr/share/yuer/actions/<pkg>/<phase>.sh`` with ``set -- <deb-arg>``
injected when top-level ``$1``/``$2`` is used.
"""

from __future__ import annotations

import os
import posixpath
import re
import shutil
import subprocess
from typing import Any

from . import audit_deb as auditlib
from . import pack as packer
from .core import elf as elflib
from .core.errors import YuerError

SCRIPT_PHASES = {
    "preinst": ("preinstall", "install"),
    "postinst": ("postinstall", "configure"),
    "prerm": ("preremove", "remove"),
    "postrm": ("preremove", "remove"),
}
PHASE_SCRIPTS = {
    "preinstall": ("preinst",),
    "postinstall": ("postinst",),
    "preremove": ("prerm", "postrm"),
}
ARCH_MAP = {"amd64": "x86_64", "arm64": "aarch64", "i386": "i686"}


def _safe_component(text: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._+~-]", "_", (text or "").strip())
    return cleaned or fallback


def package_meta(report: dict[str, Any], deb_path: str) -> tuple[str, str, str | None]:
    """Return ``(name, version, arch)`` from the deb control fields."""
    ctl = report.get("control") or {}
    stem = os.path.basename(deb_path).removesuffix(".deb")
    name = _safe_component(ctl.get("package") or stem, "pkg")
    version = _safe_component(ctl.get("version") or "0", "0")
    raw_arch = str(ctl.get("architecture") or "")
    arch = ARCH_MAP.get(raw_arch, raw_arch or None)
    return name, version, arch


def default_ledger(root: str = "/") -> str | None:
    candidates = [
        os.path.join(root, "var/lib/yuer/pkgdb.json"),
        "/mnt/img_lfs/var/lib/yuer/pkgdb.json",
    ]
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    return None


def _stage_library_map(stage: str) -> dict[str, list[str]]:
    """Map library basename / DT_SONAME -> all stage-relative paths.

    Several copies can share one soname (e.g. WeChat ships libffmpeg.so in
    three VLC plugin directories); the caller picks the copy closest to the
    referring ELF (or one already reachable via its RUNPATH).
    """
    found: dict[str, list[str]] = {}
    for root, _dirs, files in os.walk(stage):
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, stage).replace(os.sep, "/")
            keys = [name]
            if not os.path.islink(full) and auditlib._is_elf(full):
                try:
                    info = elflib.parse(full)
                except Exception:
                    info = None
                if info is not None and info.soname:
                    keys.append(info.soname)
            for key in keys:
                found.setdefault(key, [])
                if rel not in found[key]:
                    found[key].append(rel)
    return found


def _path_distance(a: str, b: str) -> int:
    pa = [part for part in a.split("/") if part]
    pb = [part for part in b.split("/") if part]
    common = 0
    for left, right in zip(pa, pb):
        if left != right:
            break
        common += 1
    return len(pa) + len(pb) - 2 * common


def _all_needed(stage: str) -> set[str]:
    needed: set[str] = set()
    for root, _dirs, files in os.walk(stage):
        for name in files:
            full = os.path.join(root, name)
            if os.path.islink(full) or not auditlib._is_elf(full):
                continue
            try:
                needed.update(elflib.parse(full).needed)
            except Exception:
                continue
    return needed


def _referenced_basenames(stage: str, needed: set[str]) -> set[str]:
    """``needed`` plus symlink targets / soname owners inside the stage."""
    ref = set(needed)
    changed = True
    while changed:
        changed = False
        for root, _dirs, files in os.walk(stage):
            for name in files:
                if name in ref:
                    continue
                full = os.path.join(root, name)
                if os.path.islink(full):
                    if name in ref:
                        continue
                    # only a symlink whose own name is referenced matters
                    continue
                if not auditlib._is_elf(full):
                    continue
                try:
                    info = elflib.parse(full)
                except Exception:
                    continue
                if info.soname and info.soname in ref:
                    ref.add(name)
                    changed = True
        # follow symlink chains whose link name is already referenced
        for root, _dirs, files in os.walk(stage):
            for name in files:
                full = os.path.join(root, name)
                if name in ref and os.path.islink(full):
                    base = os.path.basename(os.readlink(full))
                    if base and base not in ref:
                        ref.add(base)
                        changed = True
    return ref


def _refresh_stage(report: dict[str, Any], stage: str, sons: dict[str, str]) -> None:
    fresh = auditlib.audit_stage(stage, sons)
    for key in ("files", "elfs", "layout", "deps", "private", "glibc_max"):
        report[key] = fresh[key]


def _fix_absolute_symlinks(
    stage: str, report: dict[str, Any],
    changes: list[str], blockers: list[str],
) -> bool:
    """Rewrite package-internal absolute symlinks to relative targets."""
    items = report["layout"].get("abs_symlinks") or []
    if not items:
        return False
    changed = False
    for item in items:
        rel, _, target = item.partition(" -> ")
        full = os.path.join(stage, rel)
        dest = os.path.join(stage, target.lstrip("/"))
        if not os.path.islink(full):
            continue
        if not os.path.lexists(dest):
            blockers.append(f"absolute symlink target not in package: {item}")
            continue
        new_target = os.path.relpath(dest, os.path.dirname(full)).replace(os.sep, "/")
        os.unlink(full)
        os.symlink(new_target, full)
        changes.append(f"relative symlink: {rel} -> {new_target} (was {target})")
        changed = True
    return changed


def _fix_dangling_symlinks(
    stage: str, ledger_files: set[str] | None, changes: list[str]
) -> bool:
    """Drop in-package dangling relative symlinks not covered by the ledger.

    A symlink whose target neither exists in the stage nor belongs to an
    installed package triggers yuer's post-install V4 error.  Absolute links
    are left for ``_fix_absolute_symlinks`` (rewrite or blocker).
    """
    changed = False
    ledger_files = ledger_files or set()
    for root, _dirs, files in os.walk(stage):
        for name in files:
            full = os.path.join(root, name)
            if not os.path.islink(full):
                continue
            rel = os.path.relpath(full, stage).replace(os.sep, "/")
            target = os.readlink(full)
            if os.path.isabs(target):
                continue
            resolved = os.path.normpath(
                os.path.join(os.path.dirname(rel), target)
            ).replace(os.sep, "/")
            if resolved.startswith("..") or resolved.startswith("/"):
                continue
            if os.path.lexists(os.path.join(stage, resolved)):
                continue
            if resolved in ledger_files:
                continue
            os.unlink(full)
            changes.append(
                f"dropped dangling symlink: {rel} -> {target} "
                "(target neither in package nor in ledger)"
            )
            changed = True
    return changed


def _drop_loader_configs(stage: str, report: dict[str, Any], changes: list[str]) -> bool:
    changed = False
    for rel in report["private"].get("loader_config") or []:
        full = os.path.join(stage, rel)
        try:
            os.unlink(full)
        except OSError:
            continue
        changes.append(f"removed loader config: {rel}")
        changed = True
    return changed


def _relocate_global_libs(
    stage: str, report: dict[str, Any], pkg_name: str,
    changes: list[str], blockers: list[str],
) -> bool:
    global_dirs = report["private"].get("global_dirs") or []
    if not global_dirs:
        return False
    needed = _referenced_basenames(stage, _all_needed(stage))
    changed = False
    target_dir = f"opt/{pkg_name}/lib"
    for rel in global_dirs:
        base = posixpath.basename(rel)
        if base not in needed:
            blockers.append(
                f"global library not referenced via DT_NEEDED (plugin or system lib?): {rel}"
            )
            continue
        dest_rel = f"{target_dir}/{base}"
        src = os.path.join(stage, rel)
        dest = os.path.join(stage, dest_rel)
        if os.path.lexists(dest):
            blockers.append(f"cannot relocate {rel}: {dest_rel} already exists")
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        try:
            os.replace(src, dest)
        except OSError as exc:
            blockers.append(f"cannot relocate {rel}: {exc}")
            continue
        changes.append(f"relocated global lib: {rel} -> {dest_rel}")
        changed = True
    return changed


def _fix_runpaths(
    stage: str, report: dict[str, Any],
    changes: list[str], blockers: list[str],
) -> bool:
    exposed = report["private"].get("exposed") or {}
    if not exposed:
        return False
    patchelf = shutil.which("patchelf")
    if not patchelf:
        blockers.append("patchelf not found; RUNPATH closure still broken (R1)")
        return False
    library_map = _stage_library_map(stage)
    by_elf: dict[str, set[str]] = {}
    for soname, elfs in exposed.items():
        for elf in elfs:
            by_elf.setdefault(elf, set()).add(soname)
    changed = False
    for elf, extra_needed in sorted(by_elf.items()):
        full = os.path.join(stage, elf)
        elf_dir = posixpath.dirname(elf)
        info = None
        if not os.path.islink(full) and auditlib._is_elf(full):
            try:
                info = elflib.parse(full)
            except Exception:
                info = None
        existing_tokens: list[str] = []
        existing_dirs: set[str] = set()
        needed: set[str] = set(extra_needed)
        if info is not None:
            needed.update(info.needed)
            raw = info.runpath if info.runpath is not None else info.rpath
            if raw:
                existing_tokens = [tok for tok in raw.split(":") if tok]
            existing_dirs = set(auditlib._origin_dirs(info, elf))
        tokens = list(existing_tokens)
        for soname in sorted(needed):
            candidates = library_map.get(soname) or []
            if not candidates:
                continue
            dirs = [posixpath.dirname(rel) for rel in candidates]
            covered = [directory for directory in dirs if directory in existing_dirs]
            if covered:
                target_dir = sorted(covered)[0]
            else:
                target_dir = min(
                    sorted(set(dirs)),
                    key=lambda directory: (_path_distance(directory, elf_dir), directory),
                )
            if target_dir in existing_dirs:
                continue  # already covered by an existing $ORIGIN token
            rel = posixpath.relpath(target_dir or ".", elf_dir or ".")
            token = "$ORIGIN" if rel == "." else "$ORIGIN/" + rel
            if token not in tokens:
                tokens.append(token)
        if tokens == existing_tokens:
            continue  # nothing to add (e.g. covered by the existing RUNPATH)
        runpath = ":".join(dict.fromkeys(tokens))
        proc = subprocess.run(
            [patchelf, "--set-rpath", runpath, full],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()
            blockers.append(
                f"patchelf failed for {elf}: {tail[-1] if tail else proc.returncode}"
            )
            continue
        changes.append(f"patchelf RUNPATH {elf}: {runpath}")
        changed = True
    return changed


def _externalize_libs(
    stage: str, targets: dict[str, str],
    changes: list[str], blockers: list[str],
) -> bool:
    """Drop bundled copies of libraries the ledger provides (R4).

    Removes the real files plus any symlink aliases (``libfoo.so`` ->
    ``libfoo.so.1`` -> ``libfoo.so.1.2.3``).  The dependency is re-derived by
    the following audit: the remaining ``DT_NEEDED`` is now covered by the
    ledger provider and ends up in ``depends``.
    """
    if not targets:
        return False
    library_map = _stage_library_map(stage)
    symlinks: list[tuple[str, str]] = []
    for root, _dirs, files in os.walk(stage):
        for name in files:
            full = os.path.join(root, name)
            if not os.path.islink(full):
                continue
            rel = os.path.relpath(full, stage).replace(os.sep, "/")
            target = os.readlink(full)
            if os.path.isabs(target):
                target_rel = target.lstrip("/")
            else:
                target_rel = os.path.normpath(
                    os.path.join(os.path.dirname(rel), target)
                ).replace(os.sep, "/")
            symlinks.append((rel, target_rel))
    changed = False
    for soname, provider in sorted(targets.items()):
        candidates = set(library_map.get(soname) or [])
        if not candidates:
            blockers.append(f"externalize: bundled file not found for {soname}")
            continue
        while True:
            added = False
            for rel, target in symlinks:
                if rel not in candidates and target in candidates:
                    candidates.add(rel)
                    added = True
            if not added:
                break
        removed = 0
        for rel in sorted(candidates):
            full = os.path.join(stage, rel)
            if not os.path.lexists(full):
                continue
            try:
                os.unlink(full)
                removed += 1
            except OSError as exc:
                blockers.append(f"externalize: cannot remove {rel}: {exc}")
        if removed:
            changes.append(
                f"externalized {soname} <- {provider} (removed {removed} file(s))"
            )
            changed = True
    return changed


def _inject_deb_arg(text: str, arg: str) -> str:
    lines = text.splitlines(keepends=True)
    header: list[str] = []
    rest = lines
    if lines and lines[0].startswith("#!"):
        header = [lines[0]]
        rest = lines[1:]
    return "".join(
        header
        + [
            "# yuer adapt: simulated Debian maintainer-script argument\n",
            f"set -- {arg}\n",
        ]
        + rest
    )


def _summarize(items: list[dict[str, Any]]) -> str:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in items:
        groups.setdefault((item["script"], item["rule"]), []).append(item)
    parts = []
    for (script, rule), rows in sorted(groups.items()):
        lines = ",".join(str(row["line"]) for row in rows[:6])
        more = "..." if len(rows) > 6 else ""
        parts.append(f"{script}:{rule} x{len(rows)} (L{lines}{more})")
    return "; ".join(parts)


def _script_blockers(report: dict[str, Any]) -> tuple[dict[str, bool], list[str]]:
    """Return ``(blocked_by_script, blocker_messages)``."""
    scripts = report["scripts"]
    blocked: dict[str, bool] = {}
    blockers: list[str] = []
    names = set(scripts.get("scripts") or {})
    for name in sorted(names):
        forb = [i for i in scripts.get("forbidden") or [] if i["script"] == name]
        neg = [
            i for i in scripts.get("negative") or []
            if i["script"] == name and i["rule"] != "deb-arg"
        ]
        if forb or neg:
            blocked[name] = True
            pieces = []
            if forb:
                pieces.append("forbidden " + _summarize(forb))
            if neg:
                pieces.append("negative " + _summarize(neg))
            blockers.append(f"script {name} not shipped: " + "; ".join(pieces))
        else:
            blocked[name] = False
    return blocked, blockers


def _ship_scripts(
    stage: str, report: dict[str, Any], pkg_name: str,
    blocked: dict[str, bool], changes: list[str], blockers: list[str],
) -> list[str]:
    scripts = report["scripts"]
    names = set(scripts.get("scripts") or {})
    shipped: list[str] = []
    action_dir = os.path.join(stage, "usr/share/yuer/actions", pkg_name)
    control_dir = os.path.join(os.path.dirname(report["data_dir"]), "control")

    for phase, sources in PHASE_SCRIPTS.items():
        present = [name for name in sources if name in names]
        if not present:
            continue
        if any(blocked.get(name) for name in present):
            continue
        parts: list[str] = []
        inject = False
        for index, source_name in enumerate(present):
            path = os.path.join(control_dir, source_name)
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError as exc:
                blockers.append(f"cannot read {source_name}: {exc}")
                parts = []
                break
            if any(
                item["script"] == source_name and item["rule"] == "deb-arg"
                for item in scripts.get("negative") or []
            ):
                inject = True
            if index == 0:
                parts.append(text)
            else:
                parts.append(f"\n# --- from {source_name} (adapted) ---\n{text}")
        if not parts:
            continue
        body = "".join(parts)
        if inject:
            # all phases of one file share the same Debian phase argument
            body = _inject_deb_arg(body, SCRIPT_PHASES[present[0]][1])
        os.makedirs(action_dir, exist_ok=True)
        target = os.path.join(action_dir, f"{phase}.sh")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(body)
        os.chmod(target, 0o644)
        rel = f"usr/share/yuer/actions/{pkg_name}/{phase}.sh"
        shipped.append(rel)
        changes.append(f"shipped script: {rel} (from {', '.join(present)})")
    return shipped


def collect_blockers(report: dict[str, Any]) -> list[str]:
    """Static blockers that prevent packing the adapted stage as-is."""
    blockers: list[str] = []
    layout = report["layout"]
    if layout["bad_top"]:
        blockers.append(f"layout: top-level outside whitelist: {layout['bad_top']}")
    if layout["lib64"]:
        blockers.append(f"layout: usr/lib64 files: {layout['lib64'][:3]}")
    if layout["identity"]:
        blockers.append(f"layout: identity files: {layout['identity']}")
    if layout["abs_symlinks"]:
        blockers.append(f"layout: absolute symlinks: {layout['abs_symlinks'][:3]}")
    missing = report["deps"].get("missing") or {}
    if missing:
        blockers.append("deps: missing system sonames: " + ", ".join(sorted(missing)[:8]))
    private = report["private"]
    if private.get("polluted"):
        blockers.append(
            "R1: bundled libs still not resolved in-tree: "
            + ", ".join(private["polluted"][:8])
        )
    if private.get("global_dirs"):
        blockers.append(
            "private libs in global dirs: " + ", ".join(private["global_dirs"][:5])
        )
    if private.get("loader_config"):
        blockers.append(
            "loader config present: " + ", ".join(private["loader_config"][:5])
        )
    scripts = report["scripts"]
    _blocked, script_blockers = _script_blockers(report)
    blockers.extend(script_blockers)
    return blockers


def adapt_deb(
    deb_path: str,
    *,
    work: str,
    ledger: str | None = None,
    fix: bool = True,
    pack: bool = False,
    release: int | None = None,
    out_dir: str = ".",
    class_: str = "port",
    depends_extra: list[str] | None = None,
    strip: bool = True,
    keep_debug: bool = False,
    progress: bool = False,
    drop_files: list[str] | None = None,
    script_overrides: str | None = None,
    externalize: list[str] | None = None,
) -> dict[str, Any]:
    """Adapt one ``.deb``; returns the audit report + adapt details."""
    if not os.path.isfile(deb_path):
        raise YuerError(f"package file not found: {deb_path}")
    if not deb_path.endswith(".deb"):
        raise YuerError(
            f"unsupported package format: {os.path.basename(deb_path)} "
            "(only .deb is supported)"
        )
    if not ledger:
        ledger = default_ledger()
    if not ledger or not os.path.isfile(ledger):
        raise YuerError(
            'no ledger found for the audit (pass --ledger <pkgdb.json> '
            "or run on an installed chunos root)"
        )

    # clean a previous work dir for this deb so stale files cannot leak in
    stem = os.path.basename(deb_path).removesuffix(".deb")
    pkg_dir = os.path.join(work, re.sub(r"[^A-Za-z0-9._-]", "_", stem))
    if os.path.isdir(pkg_dir):
        shutil.rmtree(pkg_dir)

    sons = auditlib.ledger_sonames(ledger)
    ledger_files = auditlib.ledger_paths(ledger)
    report = auditlib.audit_deb(deb_path, work, sons, ledger_files)
    stage = report["data_dir"]
    name, version, arch = package_meta(report, deb_path)
    changes: list[str] = []
    blockers: list[str] = []

    if fix:
        control_dir = os.path.join(os.path.dirname(stage), "control")
        if drop_files:
            for rel in drop_files:
                rel = rel.strip()
                if not rel:
                    continue
                if rel.startswith("/") or ".." in rel.split("/"):
                    blockers.append(f"drop-files: illegal path {rel!r}")
                    continue
                full = os.path.join(stage, rel)
                if not os.path.lexists(full):
                    blockers.append(f"drop-files: not found: {rel}")
                    continue
                if os.path.isdir(full) and not os.path.islink(full):
                    blockers.append(f"drop-files: is a directory: {rel}")
                    continue
                os.unlink(full)
                changes.append(f"dropped file: {rel}")
            _refresh_stage(report, stage, sons)
        if script_overrides:
            if not os.path.isdir(script_overrides):
                blockers.append(f"script-overrides: not a directory: {script_overrides}")
            else:
                touched = False
                for script_name in ("preinst", "postinst", "prerm", "postrm"):
                    source = os.path.join(script_overrides, script_name)
                    if not os.path.isfile(source):
                        continue
                    with open(source, encoding="utf-8", errors="replace") as handle:
                        text_o = handle.read()
                    with open(os.path.join(control_dir, script_name), "w", encoding="utf-8") as handle:
                        handle.write(text_o)
                    changes.append(f"script override: {script_name} (from {script_overrides})")
                    touched = True
                if touched:
                    report["scripts"] = auditlib.audit_scripts(control_dir, ledger_files)
        if externalize is not None:
            candidates = dict(report["private"].get("externalizable") or {})
            if any(item == "*" for item in externalize):
                selected = candidates
            else:
                selected = {}
                for soname in externalize:
                    if soname in candidates:
                        selected[soname] = candidates[soname]
                    else:
                        blockers.append(
                            f"externalize: not an R4 candidate: {soname} "
                            f"(candidates: {', '.join(sorted(candidates))})"
                        )
            if _externalize_libs(stage, selected, changes, blockers):
                _refresh_stage(report, stage, sons)
        if _fix_absolute_symlinks(stage, report, changes, blockers):
            _refresh_stage(report, stage, sons)
        if _drop_loader_configs(stage, report, changes):
            _refresh_stage(report, stage, sons)
        if _relocate_global_libs(stage, report, name, changes, blockers):
            _refresh_stage(report, stage, sons)
        if _fix_dangling_symlinks(stage, ledger_files, changes):
            _refresh_stage(report, stage, sons)
        if _fix_runpaths(stage, report, changes, blockers):
            _refresh_stage(report, stage, sons)
        blocked, script_blockers = _script_blockers(report)
        shipped = _ship_scripts(stage, report, name, blocked, changes, blockers)
    else:
        shipped = []
        blockers.extend(collect_blockers(report))

    # final static checks after fixes + script landing
    final_blockers = collect_blockers(report)
    seen: set[str] = set()
    merged: list[str] = []
    for item in blockers + final_blockers:
        if item not in seen:
            seen.add(item)
            merged.append(item)
    blockers = merged

    result: dict[str, Any] = dict(report)
    result["stage"] = stage
    result["package_meta"] = {"name": name, "version": version, "arch": arch}
    result["fixes"] = changes
    result["shipped_scripts"] = shipped
    result["blockers"] = blockers
    result["packed"] = None

    if pack:
        if blockers:
            return result
        depends = sorted(
            {provider for provider in (report["deps"].get("ok_ledger") or {}).values()}
        )
        for extra in depends_extra or []:
            if extra and extra not in depends:
                depends.append(extra)
        kwargs: dict[str, Any] = dict(
            name=name,
            version=version,
            class_=class_,
            depends_required=depends,
            out_dir=out_dir,
            strip=strip,
            keep_debug=keep_debug,
            progress=progress,
        )
        if release is not None:
            kwargs["release"] = release
        if arch:
            kwargs["arch"] = arch
        result["packed"] = packer.pack(stage, **kwargs)
    return result
