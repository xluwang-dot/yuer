"""convertdebtochun — audit a .deb for the yuer adapt path.

**Read-only** audit (used by ``yuer adapt`` and ``python3 -m yuer.audit_deb``):
nothing outside ``--work <dir>`` is written.  Official-source vendor debs are
assumed; the goal is the package installing/running correctly without
polluting the chunos system, not anonymous-input security screening.

Report sections:

1. *layout*   — data tree fits chunos landing rules (whitelist top level, no
                lib64, no absolute symlinks, no identity files);
2. *deps*     — every non-bundled ``DT_NEEDED`` soname matched against the
                ledger soname index; missing ones listed with their users;
3. *private*  — bundled-library containment:
                - R1: each bundled reference must be resolved by the ELF's own
                  RUNPATH/RPATH ``$ORIGIN`` expansion to the real file in the
                  package tree; otherwise the loader falls back to the system
                  cache (wrong ABI) or fails;
                - R2: bundled sonames colliding with ledger sonames;
                - R4: externalization candidates (bundled soname already in
                  the ledger — drop the copy and depend on the chunos package);
                - pollution entry points: libs placed in global library dirs,
                  global loader config files;
4. *scripts*  — maintainer scripts hitting three lists (official debs only):
                - forbidden: global loader config / network / D12 identity
                  files;
                - negative (must handle): Debian machinery (dpkg/debconf/
                  update-alternatives/apparmor/ucf/...), top-level Debian
                  args ``$1/$2``, modifying existing system files, glob writes;
                - notice (user should know, no action): new external files,
                  accounts, services, user data, processes.
                Everything not hitting a list ships verbatim through yuer's
                I/Y shipped-script mechanism;
5. *verdict*  — summary and go/no-go (blocked by layout/R1/forbidden).

Usage:
    python3 -m yuer.audit_deb <x.deb>... [--work DIR] [--json] [--ledger FILE]
    yuer adapt <x.deb> [--work DIR] [--ledger FILE] [--no-fix] [--pack]

stdlib only; the deb shell is ``ar``-parsed in pure Python and every
compression Python lacks (zstd) falls back to the ``zstd`` binary.
"""

from __future__ import annotations

import argparse
import gzip
import json
import lzma
import os
import posixpath
import re
import shlex
import shutil
import stat as statmod
import struct
import subprocess
import sys
import tarfile
import tempfile
from typing import Any

from .core import elf as elflib
from .core.elf import ElfError, NotElf

# Landing whitelist — keep in sync with yuer.core.tree.ALLOWED_TOP.
ALLOWED_TOP = frozenset(
    {"usr", "etc", "var", "lib", "lib64", "bin", "sbin", "opt"}
)
IDENTITY_PATHS = frozenset(
    {"etc/passwd", "etc/shadow", "etc/group", "etc/gshadow"}
)

AR_MAGIC = b"!<arch>\n"
DEB_MEMBERS = ("debian-binary", "control.tar", "data.tar")

# ---------------------------------------------------------------------------
# ar archive (deb shell) — pure Python, no external tool
# ---------------------------------------------------------------------------
def _ar_members(path: str) -> list[tuple[str, bytes]]:
    """Yield ``(name, content)`` of an ar archive's members."""
    with open(path, "rb") as handle:
        magic = handle.read(8)
        if magic != AR_MAGIC:
            raise ValueError(f"not an ar archive: {path}")
        out: list[tuple[str, bytes]] = []
        while True:
            head = handle.read(60)
            if not head:
                break
            if len(head) < 60:
                raise ValueError("truncated ar member header")
            name = head[0:16].decode("ascii", "replace").rstrip()
            size_field = head[48:58].decode("ascii", "replace").strip()
            size = int(size_field)
            # GNU long-name table: entries look like /123.
            if name.startswith("/") and name[1:].isdigit():
                data = handle.read(size)
                if size % 2:
                    handle.read(1)
                continue
            content = handle.read(size)
            if size % 2:
                handle.read(1)  # members are 2-byte aligned
            out.append((name.rstrip("/"), content))
    return out


def _tar_mode(name: str) -> str:
    """``control.tar.xz`` -> the tarfile open mode for it."""
    suffix = name.rsplit(".", 1)[-1]
    return {
        "xz": "r:xz", "gz": "r:gz", "bz2": "r:bz2", "lzma": "r:xz",
    }.get(suffix, "r:*")


# ---------------------------------------------------------------------------
# Ledger soname index
# ---------------------------------------------------------------------------
def ledger_sonames(pkgdb_path: str) -> dict[str, str]:
    """Map ``soname -> package`` from an installed-tree ``pkgdb.json``.

    Both plain files under ``usr/lib`` and their symlink names count: the
    loader resolves through either. This is a *soname index*, not a file
    inventory — basenames only.
    """
    with open(pkgdb_path, encoding="utf-8") as handle:
        db = json.load(handle)
    index: dict[str, str] = {}
    for name, entry in (db.get("packages") or {}).items():
        for row in entry.get("files") or []:
            path = row.get("path") or ""
            if not path.startswith("usr/lib") or ".so" not in os.path.basename(path):
                continue
            index.setdefault(os.path.basename(path), name)
            link = row.get("link")
            if link and ".so" in link:
                index.setdefault(os.path.basename(link), name)
    return index


# ---------------------------------------------------------------------------
# Stage audit
# ---------------------------------------------------------------------------
def ledger_paths(pkgdb_path: str) -> set[str]:
    """All paths owned by installed packages (relative, no leading slash)."""
    with open(pkgdb_path, encoding="utf-8") as handle:
        db = json.load(handle)
    out: set[str] = set()
    for entry in (db.get("packages") or {}).values():
        for row in entry.get("files") or []:
            if row.get("kind") == "dir":
                continue
            path = str(row.get("path") or "").lstrip("/")
            if path:
                out.add(path)
    return out


def _is_elf(path: str) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(4) == elflib.MAGIC
    except OSError:
        return False


def _origin_dirs(info: elflib.ElfInfo, elf_rel: str) -> list[str]:
    """Stage-relative directories reachable via this ELF's ``$ORIGIN`` paths.

    Only RUNPATH/RPATH entries that resolve inside the package tree count:
    absolute paths point at the build host, plain relative paths depend on the
    runtime cwd, and neither proves that a bundled copy is reached.
    """
    raw = info.runpath if info.runpath is not None else info.rpath
    if not raw:
        return []
    elf_dir = posixpath.dirname(elf_rel)
    dirs: list[str] = []
    for token in raw.split(":"):
        token = token.strip()
        if not token:
            continue
        if token.startswith("${ORIGIN}"):
            token = elf_dir + token[len("${ORIGIN}"):]
        elif token.startswith("$ORIGIN"):
            token = elf_dir + token[len("$ORIGIN"):]
        else:
            continue
        norm = posixpath.normpath(token)
        if norm == ".":
            dirs.append("")
        elif not norm.startswith(".."):
            dirs.append(norm)
    return dirs


def _covers_needed(
    stage: str, elf_rel: str, info: elflib.ElfInfo, needed: str
) -> bool:
    for directory in _origin_dirs(info, elf_rel):
        if os.path.exists(os.path.join(stage, directory, needed)):
            return True
    return False


GLOBAL_LIB_DIRS = ("usr/lib/", "lib/", "lib64/", "usr/lib64/", "usr/local/lib/")
LOADER_CONFIG_PREFIXES = ("etc/ld.so.conf", "etc/ld.so.preload")


def audit_stage(stage: str, sons: dict[str, str]) -> dict[str, Any]:
    """Walk the unpacked data tree; run layout / deps / private checks."""
    layout: dict[str, Any] = {
        "bad_top": {}, "lib64": [], "abs_symlinks": [], "identity": [],
        "setuid": [], "top_counts": {},
    }
    elfs: list[dict[str, Any]] = []
    all_files: list[str] = []
    n_elf = n_files = 0

    for root, dirs, files in os.walk(stage):
        rel_root = os.path.relpath(root, stage)
        top = "" if rel_root == "." else rel_root.split(os.sep, 1)[0]
        names = list(files)
        # A symlink to a directory shows up in ``dirs``; it is still a single
        # staged entry the layout checks must see (e.g. etc/fonts/conf.d/...).
        dirs.sort()
        walk_dirs = []
        for name in dirs:
            full = os.path.join(root, name)
            if os.path.islink(full):
                names.append(name)
            else:
                walk_dirs.append(name)
        dirs[:] = walk_dirs
        layout["top_counts"][top] = layout["top_counts"].get(top, 0) + len(names)
        if top and top not in ALLOWED_TOP:
            layout["bad_top"].setdefault(top, 0)
            layout["bad_top"][top] += len(names)
        for name in names:
            n_files += 1
            full = os.path.join(root, name)
            rel = os.path.relpath(full, stage).replace(os.sep, "/")
            all_files.append(rel)
            if rel.startswith("usr/lib64/") or rel == "usr/lib64":
                layout["lib64"].append(rel)
            if rel in IDENTITY_PATHS:
                layout["identity"].append(rel)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if statmod.S_ISLNK(st.st_mode):
                target = os.readlink(full)
                if target.startswith("/"):
                    layout["abs_symlinks"].append(f"{rel} -> {target}")
                continue
            if statmod.S_ISREG(st.st_mode) and st.st_mode & 0o6000:
                layout["setuid"].append(f"{rel} ({oct(st.st_mode & 0o7777)})")
            if not _is_elf(full):
                continue
            n_elf += 1
            try:
                info = elflib.parse(full)
            except (NotElf, ElfError):
                continue
            elfs.append({
                "rel": rel,
                "dir": posixpath.dirname(rel),
                "info": info,
            })

    bundled_sonames: set[str] = {
        item["info"].soname for item in elfs if item["info"].soname
    }
    bundled_names = set(bundled_sonames) | {
        posixpath.basename(rel) for rel in all_files
        if ".so" in posixpath.basename(rel)
    }

    # --- dependency closure -------------------------------------------------
    missing: dict[str, list[str]] = {}
    ok_ledger: dict[str, str] = {}
    for item in elfs:
        info: elflib.ElfInfo = item["info"]
        for needed in info.needed:
            if needed in bundled_names:
                continue
            provider = sons.get(needed)
            if provider:
                ok_ledger.setdefault(needed, provider)
            else:
                missing.setdefault(needed, []).append(item["rel"])

    # --- private containment (R1) -------------------------------------------
    # A bundled lib is covered for a referring ELF only when that ELF's own
    # RUNPATH/RPATH expands ($ORIGIN) to a directory that really contains the
    # file. Otherwise the loader falls back to the system cache (same soname,
    # wrong ABI) or fails to find it at all.
    exposed: dict[str, list[str]] = {}
    contained: set[str] = set()
    for item in elfs:
        info = item["info"]
        for needed in info.needed:
            if needed not in bundled_names:
                continue
            if _covers_needed(stage, item["rel"], info, needed):
                contained.add(needed)
            else:
                exposed.setdefault(needed, []).append(item["rel"])
    polluted = sorted(exposed)

    # --- R2 / R4: bundled sonames that the ledger already provides ----------
    collisions = sorted(bundled_sonames & set(sons))
    externalizable = {name: sons[name] for name in collisions}

    # --- pollution entry points outside the package's own tree --------------
    global_dirs = sorted(
        rel for rel in all_files
        if rel.startswith(GLOBAL_LIB_DIRS)
        and ".so" in posixpath.basename(rel)
    )
    loader_config = sorted(
        rel for rel in all_files if rel.startswith(LOADER_CONFIG_PREFIXES)
    )

    glibc_max = max(
        (item["info"].glibc_max for item in elfs if item["info"].glibc_max),
        default=None,
    )

    return {
        "files": n_files,
        "elfs": n_elf,
        "layout": layout,
        "deps": {"ok_ledger": ok_ledger, "missing": missing},
        "private": {
            "exposed": {k: v for k, v in sorted(exposed.items())},
            "polluted": polluted,
            "collisions": collisions,
            "contained": sorted(contained),
            "externalizable": externalizable,
            "global_dirs": global_dirs,
            "loader_config": loader_config,
        },
        "glibc_max": glibc_max,
    }


# ---------------------------------------------------------------------------
# maintainer scripts: forbidden / negative (must handle) / notice
# ---------------------------------------------------------------------------
# Everything not hitting a list is shipped verbatim through yuer's shipped-
# script mechanism (the user chooses I/Y/N).  No per-statement A/B/C/D
# classification any more (simplified 2026-12-31, official vendor debs only).
FORBIDDEN_COMMANDS = {
    "wget": ("network", "no network install/download at install time (fetch at build time or drop)"),
    "curl": ("network", "no network install/download at install time (fetch at build time or drop)"),
    "apt": ("network", "no network install/download at install time (fetch at build time or drop)"),
    "apt-get": ("network", "no network install/download at install time (fetch at build time or drop)"),
    "aptitude": ("network", "no network install/download at install time (fetch at build time or drop)"),
    "pip": ("network", "no network package install from a maintainer script"),
    "pip3": ("network", "no network package install from a maintainer script"),
    "npm": ("network", "no network package install from a maintainer script"),
    "yum": ("network", "no network install/download at install time (fetch at build time or drop)"),
    "dnf": ("network", "no network install/download at install time (fetch at build time or drop)"),
    "snap": ("network", "no network install/download at install time (fetch at build time or drop)"),
    "git": ("network", "no repository fetch from a maintainer script"),
}

NEGATIVE_COMMANDS = {
    "dpkg": ("deb-machinery", "remove (no equivalent in yuer)"),
    "dpkg-trigger": ("deb-machinery", "remove (yuer has no trigger concept)"),
    "dpkg-maintscript-helper": ("deb-machinery", "remove (no equivalent in yuer)"),
    "dpkg-divert": ("deb-machinery", "remove or use a static path"),
    "dpkg-statoverride": ("deb-machinery", "remove (permissions are declared in the manifest)"),
    "debconf": ("deb-machinery", "remove; write answers as static /etc config (yuer D13)"),
    "db_input": ("deb-machinery", "remove; write answers as static /etc config (yuer D13)"),
    "db_go": ("deb-machinery", "remove; write answers as static /etc config (yuer D13)"),
    "db_stop": ("deb-machinery", "remove"),
    "db_set": ("deb-machinery", "remove; write answers as static /etc config (yuer D13)"),
    "update-alternatives": ("deb-machinery", "replace with a shipped relative symlink (pick one target) or review manually"),
    "apparmor_parser": ("deb-machinery", "delete the block (chunos does not use AppArmor)"),
    "ucf": ("deb-machinery", "remove; ship the config file under /etc (yuer D13)"),
    "pam-auth-update": ("deb-machinery", "remove; use static /etc/pam.d or handle manually"),
}

NOTICE_COMMANDS = {
    "useradd": "account", "userdel": "account", "usermod": "account",
    "groupadd": "account", "groupdel": "account", "groupmod": "account",
    "adduser": "account", "deluser": "account", "passwd": "account",
    "chpasswd": "account", "gpasswd": "account", "setcap": "account",
    "systemctl": "service", "service": "service", "udevadm": "service",
    "update-rc.d": "service", "invoke-rc.d": "service",
    "start-stop-daemon": "service", "systemd-tmpfiles": "service",
    "systemd-sysusers": "service",
    "kill": "process", "pkill": "process", "killall": "process",
}

WRITE_COMMANDS = {
    "cp", "mv", "install", "ln", "rm", "rmdir", "mkdir",
    "chmod", "chown", "chgrp", "touch", "tee", "dd",
}

_VAR_ASSIGN_RE = re.compile(
    r"(?:^|[;&|]\s*|\s)([A-Za-z_][A-Za-z0-9_]*)="
    r"(\"[^\"]*\"|'[^']*'|[^\s;&|]+)"
)
_DEB_ARG_RE = re.compile(r"(?<![A-Za-z0-9_])\$(?:\{)?[12](?:\})?")

_SKIP_WRITE_PREFIXES = (
    "/dev/", "/proc/", "/sys/", "/tmp/", "/run/", "/var/log/", "/var/tmp/",
)
_GLOBAL_WRITE_PREFIXES = ("/opt/", "/opt")


def _code_part(line: str) -> str:
    """Drop a trailing shell comment (respecting quotes); keep the rest."""
    out: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            out.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
                out.append(ch)
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                break
            else:
                out.append(ch)
        i += 1
    return "".join(out)


def _strip_quoted(text: str) -> str:
    out: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < len(text):
                i += 2
                continue
            if ch == quote:
                quote = None
            out.append(" ")
        else:
            if ch in ("'", '"'):
                quote = ch
                out.append(" ")
            else:
                out.append(ch)
        i += 1
    return "".join(out)


def _collect_vars(lines: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in lines:
        for match in _VAR_ASSIGN_RE.finditer(_code_part(raw)):
            name, value = match.group(1), match.group(2)
            if value[:1] in ("'", '"') and value[:1] == value[-1:]:
                value = value[1:-1]
            if "/" in value:
                out[name] = value
    return out


def _expand_vars(line: str, variables: dict[str, str]) -> str:
    if "$" not in line or not variables:
        return line
    pattern = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")

    def repl(match: "re.Match[str]") -> str:
        name = match.group(1) or match.group(2)
        return variables.get(name, match.group(0))

    for _ in range(2):
        line = pattern.sub(repl, line)
    return line


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[A-Za-z0-9_./+-]+", _strip_quoted(text)))


def _bases(tokens: set[str]) -> set[str]:
    return {tok.rsplit("/", 1)[-1] for tok in tokens}


def _is_write_line(code: str, bases: set[str]) -> bool:
    if bases & WRITE_COMMANDS:
        return True
    if "sed" in bases and re.search(r"(?:^|\s)-i(?:\.\w+)?(?=\s|$)", code):
        return True
    return bool(re.search(r"(?<![0-9&<>])>>?(?![&=])", code))


def _match_prefix(base: str, table: dict[str, Any]) -> str | None:
    if base in table:
        return base
    if base.startswith("dpkg-"):
        return "dpkg"
    return None


def _function_lines(lines: list[str]) -> set[int]:
    """Line numbers inside shell function bodies (1-based).

    ``$1`` inside a function is the function argument, not the Debian
    maintainer-script argument; only top-level ``$1``/``$2`` matter.
    """
    inside: set[int] = set()
    depth = 0
    active = False
    pending = False
    header_re = re.compile(
        r"^(?:function\s+)?[A-Za-z_][A-Za-z0-9_]*\s*(?:\(\s*\))?\s*\{?\s*$"
    )
    for lineno, raw in enumerate(lines, 1):
        code = _code_part(raw)
        stripped = code.strip()
        if not stripped:
            if active:
                inside.add(lineno)
            continue
        if not active:
            if pending:
                if stripped.startswith("{"):
                    active = True
                    pending = False
                    inside.add(lineno)
                    depth = _strip_quoted(code).count("{") - _strip_quoted(code).count("}")
                    if depth <= 0:
                        active = False
                    continue
                pending = False
            if header_re.match(stripped) and re.search(
                r"\{\s*$|^function\s+[A-Za-z_][A-Za-z0-9_]*\s*\{?\s*$",
                stripped,
            ) or (
                re.match(r"^(?:function\s+)?[A-Za-z_][A-Za-z0-9_]*\s*\(\s*\)\s*$", stripped)
            ):
                if separated := re.match(
                    r"^(?:function\s+)?[A-Za-z_][A-Za-z0-9_]*\s*\(\s*\)\s*$",
                    stripped,
                ):
                    pending = True
                    continue
                active = True
                inside.add(lineno)
                plain = _strip_quoted(code)
                depth = plain.count("{") - plain.count("}")
                if depth <= 0:
                    active = False
            continue
        inside.add(lineno)
        plain = _strip_quoted(code)
        depth += plain.count("{") - plain.count("}")
        if depth <= 0:
            active = False
            depth = 0
    return inside


_LEADING_KEYWORDS = {
    "if", "then", "elif", "else", "do", "while", "until", "!", "exec",
    "command", "time", "sudo", "env",
}
_REDIRECT_TOKEN_RE = re.compile(r"^(?:\d*|&)(>>?)(.+)$")


def _split_segments(text: str) -> list[str]:
    segments: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in ";&|\n":
            segment = "".join(buf).strip()
            if segment:
                segments.append(segment)
            buf = []
            while i < len(text) and text[i] in ";&| \t\n":
                i += 1
            continue
        if ch == "#" and (i == 0 or text[i - 1].isspace()):
            break
        buf.append(ch)
        i += 1
    segment = "".join(buf).strip()
    if segment:
        segments.append(segment)
    return segments


def _segment_tokens(segment: str) -> list[str]:
    try:
        return shlex.split(segment, comments=False, posix=True)
    except ValueError:
        return segment.split()


def _write_targets(expanded: str) -> list[str]:
    """Extract absolute-path write targets from one shell line (approximate).

    Understands the simple write commands (cp/mv/install/ln/rm/mkdir/chmod/
    chown/...), ``sed -i`` and redirections.  Reads (the source operand of cp)
    and log text are not targets.
    """
    text = re.sub(r"\$\([^)]*\)|`[^`]*`", "X", expanded)
    targets: list[str] = []
    for segment in _split_segments(text):
        tokens = _segment_tokens(segment)
        # redirections first
        skip_next = False
        for index, token in enumerate(tokens):
            if skip_next:
                skip_next = False
                continue
            if token in (">", ">>"):
                if index + 1 < len(tokens):
                    targets.append(tokens[index + 1])
                continue
            match = _REDIRECT_TOKEN_RE.match(token)
            if match:
                targets.append(match.group(2))
        # find the command token (skip keywords / VAR=value assignments)
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in _LEADING_KEYWORDS or _VAR_ASSIGN_RE.match(tok + "="):
                idx += 1
                continue
            break
        if idx >= len(tokens):
            continue
        args = tokens[idx + 1:]
        cmd = tokens[idx].rsplit("/", 1)[-1]
        if cmd in ("cp", "mv", "install"):
            nonopts = [a for a in args if not a.startswith("-")]
            if "-t" in args and args.index("-t") + 1 < len(args):
                targets.append(args[args.index("-t") + 1])
            elif cmd == "install" and any(
                a == "-d" or a.startswith("--directory") for a in args
            ):
                targets.extend(nonopts)
            elif len(nonopts) >= 2:
                targets.append(nonopts[-1])
        elif cmd == "ln":
            nonopts = [a for a in args if not a.startswith("-")]
            if "-t" in args and args.index("-t") + 1 < len(args):
                targets.append(args[args.index("-t") + 1])
            elif nonopts:
                targets.append(nonopts[-1])
        elif cmd in ("rm", "rmdir", "mkdir", "touch", "tee"):
            targets.extend(a for a in args if not a.startswith("-"))
        elif cmd in ("chmod", "chown", "chgrp"):
            nonopts = [a for a in args if not a.startswith("-")]
            targets.extend(nonopts[1:])
        elif cmd == "dd":
            targets.extend(a[3:] for a in args if a.startswith("of="))
        elif cmd == "sed":
            inplace = any(
                a == "--in-place" or (a.startswith("-i") and not a.startswith("-i-"))
                for a in args
            )
            if inplace:
                nonopts = [a for a in args if not a.startswith("-")]
                has_script_opt = any(
                    a in ("-e", "-f") or a.startswith("-e") or a.startswith("-f")
                    for a in args
                )
                if has_script_opt:
                    targets.extend(nonopts)
                elif len(nonopts) > 1:
                    targets.extend(nonopts[1:])
    return [t for t in targets if t.startswith("/")]


def audit_scripts(
    control_dir: str, ledger_files: set[str] | None = None
) -> dict[str, Any]:
    """Classify maintainer scripts into forbidden / negative / notice lists.

    Only hits are reported; statements not hitting a list are shipped verbatim
    through yuer's shipped-script (I/Y) mechanism.  ``ledger_files`` (relative
    paths owned by installed packages) distinguishes an external *new* file
    (notice) from modifying an existing system file (negative).
    """
    result: dict[str, Any] = {
        "scripts": {}, "conffiles": [], "other_files": [],
        "forbidden": [], "negative": [], "notice": [],
    }
    forbidden: list[dict[str, Any]] = []
    negative: list[dict[str, Any]] = []
    notice: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, str]] = set()

    def report_list(name: str, lineno: int, text: str, category: str,
                    rule: str, fix: str = "") -> None:
        key = (name, lineno, category, rule)
        if key in seen:
            return
        seen.add(key)
        item: dict[str, Any] = {
            "script": name, "line": lineno, "text": text, "rule": rule,
        }
        if fix:
            item["fix"] = fix
        (forbidden if category == "forbidden"
         else negative if category == "negative" else notice).append(item)

    for name in sorted(os.listdir(control_dir)):
        path = os.path.join(control_dir, name)
        if not os.path.isfile(path):
            continue
        if name not in ("preinst", "postinst", "prerm", "postrm", "conffiles"):
            result["other_files"].append(name)
            continue
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
        if name == "conffiles":
            result["conffiles"] = [
                ln.strip() for ln in lines
                if ln.strip() and not ln.strip().startswith("#")
            ]
            continue
        result["scripts"][name] = len(lines)
        variables = _collect_vars(lines)
        function_lines = _function_lines(lines)

        for lineno, raw in enumerate(lines, 1):
            code = _code_part(raw)
            if not code.strip():
                continue
            expanded = _expand_vars(code, variables)
            tokens = _tokens(expanded)
            bases = _bases(tokens)
            text = raw.strip()[:200]

            # --- forbidden: loader config / global LD_* / network / D12 ---
            if "/etc/ld.so.conf" in code or "/etc/ld.so.preload" in code:
                report_list(name, lineno, text, "forbidden", "loader-config",
                            "forbidden: do not touch global loader config; use in-package RUNPATH")
            if (
                ("LD_LIBRARY_PATH" in code or "LD_PRELOAD" in code)
                and any(p in code for p in ("/etc/profile", "/etc/environment",
                                            "/etc/bash.bashrc", "/etc/zsh"))
            ):
                report_list(name, lineno, text, "forbidden", "loader-env",
                            "forbidden: do not set global LD_LIBRARY_PATH/LD_PRELOAD")
            for base in sorted(bases):
                if base in FORBIDDEN_COMMANDS:
                    rule, fix = FORBIDDEN_COMMANDS[base]
                    report_list(name, lineno, text, "forbidden", rule, fix)
            identity_hit = [p for p in ("/etc/passwd", "/etc/shadow",
                                        "/etc/group", "/etc/gshadow")
                            if p in code]
            if identity_hit and _is_write_line(code, bases):
                report_list(name, lineno, text, "forbidden", "identity-file",
                            "forbidden (D12): do not modify /etc/passwd|shadow|group|gshadow")

            # --- negative: Debian machinery / deb args / existing-file writes
            for base in sorted(bases):
                hit = _match_prefix(base, NEGATIVE_COMMANDS)
                if hit:
                    rule, fix = NEGATIVE_COMMANDS[hit]
                    report_list(name, lineno, text, "negative", rule, fix)
            if "/etc/apparmor.d" in code:
                report_list(name, lineno, text, "negative", "deb-machinery",
                            "delete the block (chunos does not use AppArmor)")
            if lineno not in function_lines and _DEB_ARG_RE.search(code):
                report_list(
                    name, lineno, text, "negative", "deb-arg",
                    "inject set -- configure|remove|install at the top, or trim branches manually",
                )
            for target in _write_targets(expanded):
                path = target.rstrip("/") or "/"
                if path.startswith(_SKIP_WRITE_PREFIXES):
                    continue
                if path.startswith(("/home/", "/root/")):
                    report_list(name, lineno, text, "notice", "user-data")
                    continue
                if path == "/opt" or path.startswith(_GLOBAL_WRITE_PREFIXES):
                    continue
                if any(ch in path for ch in "*?["):
                    report_list(
                        name, lineno, text, "negative", "external-write-glob",
                        "glob write outside the package: review / use explicit paths",
                    )
                    continue
                rel = path.lstrip("/")
                if ledger_files is not None and rel in ledger_files:
                    report_list(
                        name, lineno, text, "negative", "modify-existing",
                        "review: modifying an existing system file; ship it statically or drop",
                    )
                else:
                    report_list(name, lineno, text, "notice", "external-write",
                                "write outside the package (new file; user should know)")

            # --- notice: accounts / services / processes / user data --------
            for base in sorted(bases):
                kind = NOTICE_COMMANDS.get(base)
                if kind:
                    report_list(name, lineno, text, "notice", kind)
            if ("getent" in bases and ("passwd" in tokens or "group" in tokens)) \
                    or "$HOME" in code or "/home/" in code or "/root/" in code:
                report_list(name, lineno, text, "notice", "user-data")

    result["forbidden"] = forbidden
    result["negative"] = negative
    result["notice"] = notice
    return result


# ---------------------------------------------------------------------------
# one deb -> report dict
# ---------------------------------------------------------------------------
def audit_deb(
    path: str, work: str, sons: dict[str, str],
    ledger_files: set[str] | None = None,
) -> dict[str, Any]:
    """Unpack into ``work/<pkgname>/`` (read-only elsewhere) and audit."""
    stem = os.path.basename(path).removesuffix(".deb")
    pkg_dir = os.path.join(work, re.sub(r"[^A-Za-z0-9._-]", "_", stem))
    os.makedirs(pkg_dir, exist_ok=True)
    data_dir = os.path.join(pkg_dir, "data")
    ctl_dir = os.path.join(pkg_dir, "control")

    members = {name: content for name, content in _ar_members(path)}
    for required in ("debian-binary",):
        if required not in members:
            raise ValueError(f"{path}: missing {required} (not a deb?)")
    control_blob = next((content for name, content in members.items()
                         if name.startswith("control.tar")), None)
    data_blob = next((content for name, content in members.items()
                      if name.startswith("data.tar")), None)
    if control_blob is None or data_blob is None:
        raise ValueError(f"{path}: missing control.tar/data.tar members")

    for target, blob in ((ctl_dir, control_blob), (data_dir, data_blob)):
        os.makedirs(target, exist_ok=True)
        probe = blob[:6]
        if probe.startswith(b"\xfd7zXZ"):
            raw = lzma.decompress(blob)
        elif probe.startswith(b"\x1f\x8b"):
            raw = gzip.decompress(blob)
        elif probe.startswith(b"\x28\xb5\x2f\xfd"):
            zstd = shutil.which("zstd")
            if not zstd:
                raise ValueError(
                    f"{path}: data.tar.zst needs the zstd binary on PATH"
                )
            tmp = tempfile.NamedTemporaryFile(suffix=".tar", delete=False)
            try:
                subprocess.run([zstd, "-d", "-c", "-"], input=blob,
                               stdout=tmp, check=True)
                tmp.close()
                with open(tmp.name, "rb") as handle:
                    raw = handle.read()
            finally:
                os.unlink(tmp.name)
        else:
            raw = blob
        with tarfile.open(fileobj=__import__("io").BytesIO(raw)) as archive:
            try:
                # deb data trees legitimately contain absolute symlinks (e.g.
                # etc/fonts/conf.d/40-wps-office.conf -> /etc/fonts/conf.avail/
                # ...); the audit must *see* them, not reject the extraction.
                archive.extractall(target, filter="fully_trusted")
            except TypeError:            # Python < 3.12: no filter kwarg
                archive.extractall(target)

    control = {}
    control_file = os.path.join(ctl_dir, "control")
    if os.path.isfile(control_file):
        with open(control_file, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if ":" in line:
                    key, _, value = line.partition(":")
                    control[key.strip().lower().replace("-", "_")] = value.strip()

    result = audit_stage(data_dir, sons)
    result["control"] = {
        k: control.get(k) for k in ("package", "version", "architecture",
                                    "depends", "pre_depends", "provides",
                                    "installed_size")
    }
    result["scripts"] = audit_scripts(ctl_dir, ledger_files)
    result["deb"] = os.path.basename(path)
    result["data_dir"] = data_dir
    return result


# ---------------------------------------------------------------------------
# report rendering
# ---------------------------------------------------------------------------
def _print_deb(report: dict[str, Any]) -> None:
    ctl = report["control"]
    print(f"deb:    {report['deb']}")
    print(f"pkg:    {ctl.get('package')} {ctl.get('version')} "
          f"({ctl.get('architecture')}, installed ≈ {ctl.get('installed_size')} KiB)")
    print(f"stage:  {report['files']} files, {report['elfs']} ELF")

    layout = report["layout"]
    if layout["top_counts"]:
        print(f"top:    {' '.join(f'{k}({v})' for k, v in sorted(layout['top_counts'].items()))}")
    problems = 0
    if layout["bad_top"]:
        print(f"  x top-level outside whitelist: {layout['bad_top']}")
        problems += 1
    if layout["lib64"]:
        print(f"  x usr/lib64: {len(layout['lib64'])} file(s) (D11)")
        problems += 1
    if layout["identity"]:
        print(f"  x identity files: {layout['identity']} (D12, hard reject)")
        problems += 1
    if layout["abs_symlinks"]:
        print(f"  x absolute symlinks: {len(layout['abs_symlinks'])}, e.g. "
              f"{layout['abs_symlinks'][:2]}")
        problems += 1
    if layout["setuid"]:
        print(f"  . setuid files: {len(layout['setuid'])} (kept and recorded in manifest)")
        for item in layout["setuid"][:5]:
            print(f"      {item}")

    deps = report["deps"]
    okd = deps["ok_ledger"]
    miss = deps["missing"]
    print(f"deps:   ledger covers {len(okd)} / missing {len(miss)}"
          f"（ELF {report['elfs']}）")
    if miss:
        for soname, users in sorted(miss.items()):
            print(f"  x {soname}  <- {len(users)} ELF(s) need it, e.g. "
                  f"{users[0]}")

    private = report["private"]
    print(f"private: externalizable(R4) {len(private['externalizable'])},"
          f" collision(R2) {len(private['collisions'])},"
          f" unresolved(R1) {len(private['polluted'])}")
    for soname, provider in sorted(private["externalizable"].items())[:8]:
        print(f"  . R4 externalizable: {soname} <- ledger {provider}")
    for soname in private["polluted"][:8]:
        users = private["exposed"][soname]
        print(f"  x R1 unresolved: {soname} <- {users[0]} (patchelf RUNPATH or externalize)")
    if private.get("global_dirs"):
        print(f"  x bundled libs in global lib dirs: {private['global_dirs'][:3]}")
    if private.get("loader_config"):
        print(f"  x global loader config: {private['loader_config'][:3]}")
    if not private["collisions"] and not private["polluted"] \
            and not private.get("global_dirs") and not private.get("loader_config"):
        print("  ok: bundled libs are all resolved in-tree; no global pollution entry")

    if report.get("glibc_max"):
        print(f"glibc:  requires GLIBC_{report['glibc_max']} (ledger glibc 2.44)")

    scripts = report["scripts"]
    if scripts["scripts"] or scripts.get("forbidden") \
            or scripts.get("negative") or scripts.get("notice"):
        sizes = ", ".join(f"{k}({v} lines)" for k, v in sorted(scripts["scripts"].items()))
        print(f"scripts: {sizes}")
        for cat, label in (("forbidden", "x forbidden"),
                           ("negative", "-> negative (must handle)"),
                           ("notice", ". notice")):
            items = scripts.get(cat) or []
            if items:
                head = items[0]
                print(f"  {label}: {len(items)}, e.g. "
                      f"{head['script']}:L{head['line']} {head['rule']}")
        if scripts.get("conffiles"):
            print(f"  conffiles: {len(scripts['conffiles'])} entry(ies) (package config list, D13)")
        if scripts.get("other_files"):
            print(f"  other control files: {scripts['other_files']}")

    verdict = (
        "ready" if problems == 0 and not private["polluted"]
        and not private.get("global_dirs") and not private.get("loader_config")
        and not scripts.get("forbidden")
        else "needs work"
    )
    print(f"verdict: {verdict} ({problems} layout problem(s), "
          f"{len(private['polluted'])} R1 issue(s), "
          f"{len(scripts.get('forbidden') or [])} forbidden)")
    print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m yuer.audit_deb",
        description="convertdebtochun read-only audit: .deb -> chunos adaptability report",
    )
    parser.add_argument("debs", nargs="+", help=".deb file path(s)")
    parser.add_argument("--work", default="/tmp/opencode/deb-audit",
                        help="extraction work directory (default /tmp/opencode/deb-audit)")
    parser.add_argument("--ledger", default=None,
                        help="pkgdb.json path (auto-detected when omitted)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    ledger = args.ledger
    if not ledger:
        for candidate in ("/mnt/img_lfs/var/lib/yuer/pkgdb.json",):
            if os.path.isfile(candidate):
                ledger = candidate
                break
    if not ledger:
        print("no ledger found (pass --ledger pkgdb.json)", file=sys.stderr)
        return 2
    sons = ledger_sonames(ledger)
    ledger_files = ledger_paths(ledger)

    reports = []
    rc = 0
    for deb in args.debs:
        try:
            report = audit_deb(deb, args.work, sons, ledger_files)
        except (ValueError, OSError, ElfError) as exc:
            print(f"audit failed: {deb}: {exc}", file=sys.stderr)
            rc = 1
            continue
        reports.append(report)
        if not args.json:
            _print_deb(report)
    if args.json:
        json.dump(reports, sys.stdout, ensure_ascii=False, indent=2)
        print()
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
