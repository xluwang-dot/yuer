#!/usr/bin/env python3
"""Scan a stage and emit ``yuer pack``'s ``--class`` / ``--depends`` arguments.

    scripts/pack-deps.py <stage-dir> [--root DIR] [--list list.md]

- ``--depends`` comes from the ELF ``DT_NEEDED`` entries inside the stage
  (**runtime** link dependencies), mapped to owning packages through the
  ledger's ``files``; this package's own libraries (stage file names / sonames)
  are excluded. Parsed in pure Python, no readelf/objdump.
- ``--class`` comes from the chunos core list's ``layer`` column: ``ports`` ->
  ``port``, everything else (core-*) -> ``core``; packages not in the list
  default to ``port`` with a warning.

Usage (emits one line of arguments, ready for ``$(...)``)::

    $ scripts/pack-deps.py /root/flow/stage/p11-kit-0.26.5
    --class core --depends glibc,libtasn1

    $ yuer pack /root/flow/stage/p11-kit-0.26.5 $(scripts/pack-deps.py ...) --out /out

Limitation (important): the ELF scan only sees **dynamically linked**
dependencies. Shell script packages (make-ca calling ``trust``), dlopen
plugins and pure data dependencies are invisible — fill those in from the
list's deps column by hand, or fold them in with ``--list-deps``.

Exit codes: 0 success; 2 bad argument/environment; 3 no ELF to scan (pure
script package, --depends empty).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

# Never leave __pycache__ inside the installed package tree (read-only image /
# ledger-owned files under /usr/lib/yuer).
sys.dont_write_bytecode = True

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from yuer.config import split_name_version  # noqa: E402

# ---- ELF parsing (PT_DYNAMIC -> DT_NEEDED / DT_SONAME) -----------------

PT_LOAD = 1
PT_DYNAMIC = 2
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14

_ELF_MAGIC = b"\x7fELF"
_EH_FMT = {1: "<16sHHIIIIIHHHHHH", 2: "<16sHHIQQQIHHHHHH"}
_PH_FMT = {1: "<IIIIIIII", 2: "<IIQQQQQQ"}
_DYN_FMT = {1: "<iI", 2: "<qQ"}
_PH_LEN = {1: 32, 2: 56}
_DYN_LEN = {1: 8, 2: 16}


def elf_dyn(path: str) -> tuple[list[str], str | None]:
    """Return ``(NEEDED list, DT_SONAME or None)``; empty for non-ELF or
    statically linked files."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return [], None
    if len(data) < 64 or data[:4] != _ELF_MAGIC:
        return [], None
    ei_class, ei_data = data[4], data[5]
    if ei_class not in _EH_FMT or ei_data not in (1, 2):
        return [], None
    endian = "<" if ei_data == 1 else ">"
    eh_fmt = endian + _EH_FMT[ei_class][1:]
    ph_fmt = endian + _PH_FMT[ei_class][1:]
    dyn_fmt = endian + _DYN_FMT[ei_class][1:]
    ph_len, dyn_len = _PH_LEN[ei_class], _DYN_LEN[ei_class]

    eh = struct.unpack_from(eh_fmt, data, 0)
    phoff, phentsize, phnum = eh[5], eh[9], eh[10]
    if phentsize < ph_len:
        return [], None

    loads: list[tuple[int, int, int]] = []       # (offset, vaddr, filesz)
    dyn_off = dyn_sz = None
    for i in range(phnum):
        off = phoff + i * phentsize
        if off + ph_len > len(data):
            break
        ph = struct.unpack_from(ph_fmt, data, off)
        if ei_class == 2:
            p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz = ph[:6]
        else:
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz = ph[:5]
        if p_type == PT_LOAD:
            loads.append((p_offset, p_vaddr, p_filesz))
        elif p_type == PT_DYNAMIC:
            dyn_off, dyn_sz = p_offset, p_filesz
    if dyn_off is None:
        return [], None

    needed_idx: list[int] = []
    soname_idx: int | None = None
    strtab_va = None
    pos, end = dyn_off, dyn_off + dyn_sz
    while pos + dyn_len <= end and pos + dyn_len <= len(data):
        tag, val = struct.unpack_from(dyn_fmt, data, pos)
        pos += dyn_len
        if tag == DT_NULL:
            break
        if tag == DT_NEEDED:
            needed_idx.append(val)
        elif tag == DT_STRTAB:
            strtab_va = val
        elif tag == DT_SONAME:
            soname_idx = val
    if strtab_va is None:
        return [], None

    strtab_off = None
    for p_offset, p_vaddr, p_filesz in loads:
        if p_vaddr <= strtab_va < p_vaddr + p_filesz:
            strtab_off = p_offset + (strtab_va - p_vaddr)
            break
    if strtab_off is None:
        return [], None

    def _cstr(idx: int) -> str | None:
        start = strtab_off + idx
        if start >= len(data):
            return None
        stop = data.find(b"\0", start)
        if stop < 0:
            return None
        return data[start:stop].decode("utf-8", "replace")

    needed = [s for s in (_cstr(i) for i in needed_idx) if s]
    soname = _cstr(soname_idx) if soname_idx is not None else None
    return needed, soname


def scan_stage(stage: str) -> tuple[set[str], set[str], int]:
    """Scan the stage; return ``(NEEDED, this package's own names, ELF count)``.

    Own names = every file name in the stage plus each ELF's DT_SONAME, used to
    exclude self-dependencies.
    """
    needed: set[str] = set()
    own: set[str] = set()
    elf_count = 0
    for root, dirs, files in os.walk(stage):
        dirs[:] = [d for d in dirs if d not in (".", "..")]
        for fn in files:
            path = os.path.join(root, fn)
            own.add(fn)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            names, soname = elf_dyn(path)
            if names or soname:
                elf_count += 1
            if soname:
                own.add(soname)
            needed.update(names)
    return needed, own, elf_count


# ---- Ledger: .so -> package name ---------------------------------------

def so_map(root: str) -> dict[str, str]:
    """Build ``so file name -> package name`` from the ledger ``files`` (first
    match wins on duplicates)."""
    path = os.path.join(root, "var", "lib", "yuer", "pkgdb.json")
    mapping: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            db = json.load(fh)
    except (OSError, ValueError):
        return mapping
    for name, entry in (db.get("packages") or {}).items():
        for row in entry.get("files") or []:
            p = str(row.get("path") or "")
            base = p.rsplit("/", 1)[-1]
            if ".so" in base:
                mapping.setdefault(base, str(name))
    return mapping


# ---- Core list: package name -> layer/deps -----------------------------

_LIST_ROW_RE = re.compile(
    r"^\s{2}(?P<cat>[a-z][a-z0-9-]*)\s*\|\s*(?P<name>[^|]+?)\s*\|\s*"
    r"(?P<layer>[a-z-]+)\s*\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|\s*"
    r"(?P<deps>[^|]+?)\s*\|"
)


def load_list(path: str) -> dict[str, dict]:
    """Parse the core list -> ``{lowercase name: {"layer":..., "deps":[...]}}``;
    {} on failure."""
    out: dict[str, dict] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                m = _LIST_ROW_RE.match(line.rstrip("\n"))
                if not m:
                    continue
                deps = m.group("deps").strip()
                dep_list = [] if deps in ("-", "", "none") else [
                    d.strip() for d in deps.split(",") if d.strip()
                ]
                out[m.group("name").strip().lower()] = {
                    "layer": m.group("layer").strip(),
                    "deps": dep_list,
                }
    except OSError:
        return {}
    return out


def detect_list(explicit: str | None) -> str | None:
    """Locate the core list: --list -> $YUER_CORE_LIST -> next to this script ->
    sibling chunosbook (authoritative) -> legacy ../dist of the repo."""
    if explicit:
        return explicit
    env = os.environ.get("YUER_CORE_LIST", "").strip()
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.dirname(here)
    for cand in (
        os.path.join(here, "chunos-core-packages.md"),
        # authoritative location: sibling chunosbook repo
        os.path.join(repo, "..", "chunosbook", "01-core-packages-spec", "chunos-core-packages.md"),
        # legacy fallback (kept for older checkouts)
        os.path.join(repo, "..", "dist", "chunos-core-packages.md"),
    ):
        if os.path.isfile(cand):
            return os.path.normpath(cand)
    return None


def layer_to_class(layer: str | None) -> str:
    """Layer -> yuer class: ports -> port, core-* -> core."""
    return "port" if layer == "ports" else "core"


# ---- Main flow ----------------------------------------------------------

def build_args(
    stage: str,
    root: str,
    list_path: str | None,
    class_override: str | None,
    exclude: set[str],
    with_list_deps: bool,
) -> dict:
    stage = os.path.normpath(stage)
    if not os.path.isdir(stage):
        raise SystemExit(f"stage directory does not exist: {stage}")

    pkg_name, _ver = split_name_version(os.path.basename(stage))
    needed, own, elf_count = scan_stage(stage)
    mapping = so_map(root)

    deps: set[str] = set()
    unmapped: set[str] = set()
    for so in sorted(needed):
        base = so.rsplit("/", 1)[-1]
        if base in own:
            continue                      # this package's own library
        owner = mapping.get(base)
        if owner:
            deps.add(owner)
        else:
            unmapped.add(base)

    listed = load_list(list_path) if list_path else {}
    entry = listed.get(pkg_name.lower())
    layer = entry["layer"] if entry else None

    # The list's deps column (hand-declared, includes non-link dependencies)
    list_deps: set[str] = set()
    if with_list_deps and entry:
        list_deps = {d.lower() for d in entry["deps"]}

    cls = class_override or layer_to_class(layer)
    if class_override is None and entry is None:
        cls = "port"                      # not in the list -> non-Core is port

    final = sorted(
        (deps | list_deps) - exclude,
        key=str.lower,
    )
    return {
        "stage": stage,
        "name": pkg_name,
        "class": cls,
        "layer": layer,
        "depends": final,
        "elf": elf_count,
        "needed": sorted(needed),
        "own": sorted(own),
        "unmapped": sorted(unmapped),
        "list_deps": sorted(list_deps),
        "list": list_path,
        "listed": entry is not None,
    }


def _warn(info: dict) -> list[str]:
    lines: list[str] = []
    if info["elf"] == 0:
        if info["list_deps"]:
            lines.append(
                "note: no ELF in stage; all dependencies come from the list's "
                "deps column (--list-deps), ELF link deps could not be measured."
            )
        else:
            lines.append(
                "warning: no ELF in stage (pure script/data package), --depends "
                "is empty; pass --list-deps or add non-link runtime deps by hand."
            )
    if info["unmapped"]:
        lines.append(
            "warning: no owning package in the ledger for these NEEDED entries "
            "(not installed or not in this library): "
            + ", ".join(info["unmapped"])
        )
    if not info["listed"]:
        lines.append(
            f"warning: package {info['name']} is not in the core list "
            f"({info['list'] or 'list not found'}), class treated as non-Core "
            f"= {info['class']}; pass --class explicitly if that is wrong."
        )
    return lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="pack-deps",
        description="scan a stage's ELF DT_NEEDED and emit yuer pack's --class/--depends",
    )
    ap.add_argument("stage", help="stage package directory to pack, e.g. /root/flow/stage/p11-kit-0.26.5")
    ap.add_argument("--root", default=os.environ.get("YUER_ROOT", "/"),
                    help="ledger root (default $YUER_ROOT or /)")
    ap.add_argument("--list", dest="list_path", default=None,
                    help="path to the core list (auto-detected by default)")
    ap.add_argument("--class", dest="class_", choices=("core", "port"), default=None,
                    help="set class explicitly, overriding the list")
    ap.add_argument("--exclude", default="",
                    help="packages to drop from depends, comma separated (e.g. glibc)")
    ap.add_argument("--list-deps", action="store_true", dest="list_deps",
                    help="fold in the list's deps column (shell script / dlopen / other non-link deps)")
    ap.add_argument("--json", action="store_true", help="emit JSON details")
    args = ap.parse_args(argv)

    list_path = detect_list(args.list_path)
    exclude = {e.strip().lower() for e in args.exclude.split(",") if e.strip()}
    info = build_args(
        args.stage, args.root, list_path, args.class_, exclude, args.list_deps,
    )

    # No ELF and no folded-in list deps -> pure script/data package with an
    # empty depends (exit code 3 as a hint).
    rc = 0 if info["elf"] or info["list_deps"] else 3

    if args.json:
        info["warnings"] = _warn(info)
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return rc

    for line in _warn(info):
        print(line, file=sys.stderr)

    parts = [f'--class {info["class"]}']
    if info["depends"]:
        # No quotes: $(...) expansion would keep them literal (the shell does
        # not re-parse), package names are [a-z0-9-] only, and commas need no
        # quoting either.
        parts.append("--depends " + ",".join(info["depends"]))
    print(" ".join(parts))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
