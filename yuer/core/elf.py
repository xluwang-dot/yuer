"""Minimal ELF reader for convertdebtochun's dependency audit (stdlib only).

Parses the pieces the audit needs straight from the file, no ``readelf``:

- ``DT_NEEDED``   — imported sonames;
- ``DT_SONAME``   — the library's own soname;
- ``DT_RPATH`` / ``DT_RUNPATH`` — embedded search paths (``$ORIGIN`` and
  ``${ORIGIN}`` forms are kept verbatim);
- the program interpreter path (``PT_INTERP``);
- the largest ``GLIBC_x.y`` symbol-version requirement (from the
  ``.gnu.version_r`` section);

Everything else is ignored. A file that is not ELF, or a truncated/unsupported
layout, raises :class:`NotElf` / :class:`ElfError`; callers walking a stage
tree treat both as "not an ELF we can reason about".
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterator

MAGIC = b"\x7fELF"

# ELF class / endianness (only the layouts Linux x86_64 / aarch64 ship).
ELFCLASS32, ELFCLASS64 = 1, 2
ELFDATA2LSB, ELFDATA2MSB = 1, 2

PT_INTERP = 3
SHT_DYNAMIC = 6
SHT_STRTAB = 3

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_RUNPATH = 29


class ElfError(ValueError):
    """The file starts with the ELF magic but cannot be parsed."""


class NotElf(ValueError):
    """The file does not start with the ELF magic."""


@dataclass
class ElfInfo:
    """What the audit needs from one ELF file."""

    needed: list[str] = field(default_factory=list)
    soname: str | None = None
    rpath: str | None = None
    runpath: str | None = None
    interpreter: str | None = None
    glibc_max: str | None = None    # e.g. "2.34" from GLIBC_2.34 requirement


def _uleb128(data: bytes, pos: int) -> tuple[int, int]:
    """Read a ULEB128 (verneed flags are dwarfed by everything else here)."""
    result = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ElfError("truncated ULEB128")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7


def _vaddr_to_offset(data: bytes, phoff: int, phnum: int, phentsize: int,
                     is64: bool, endian: str,
                     vaddr: int | None) -> int | None:
    """Translate a virtual address to a file offset via the PT_LOAD segments.

    Returns ``vaddr`` unchanged when no mapping covers it (callers then treat
    it as a raw offset, the common position-independent case where vaddr ==
    offset).
    """
    if vaddr is None:
        return None
    PT_LOAD = 1
    for index in range(phnum):
        off = phoff + index * phentsize
        if off + phentsize > len(data):
            break
        if is64:
            p_type, _flags, p_offset, p_vaddr, _pa, p_filesz, _memsz = \
                struct.unpack_from(endian + "IIQQQQQ", data, off)
        else:
            p_type, _flags, p_offset, p_vaddr, _pa, p_filesz, _memsz = \
                struct.unpack_from(endian + "IIIIIII", data, off)
        if p_type == PT_LOAD and p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return vaddr


def _read_verneed(data: bytes, sections: "Iterator[tuple[int, int, int]]",
                  is64: bool, endian: str,
                  strtab_off: int | None) -> str | None:
    """Largest ``GLIBC_x.y`` from the ``.gnu.version_r`` section (SHT_GNU_verneed).

    ``sections`` yields ``(sh_type, sh_offset, sh_size)`` for every section;
    only the verneed section is consumed. Aux entry names index
    ``strtab_off`` (the .dynstr the caller resolved from DT_STRTAB).
    """
    SHT_GNU_verneed = 0x6FFFFFFE
    verneed_off = verneed_size = None
    for sh_type, sh_offset, sh_size in sections:
        if sh_type == SHT_GNU_verneed:
            verneed_off, verneed_size = sh_offset, sh_size
            break
    if verneed_off is None or strtab_off is None:
        return None
    blob = data[verneed_off:verneed_off + verneed_size]
    entry_size = 16 if is64 else 16
    largest = ""
    offset = 0
    while offset + entry_size <= len(blob):
        _version, _count, file_name_off, aux_off, _next_off = struct.unpack_from(
            endian + ("IHHII" if is64 else "IHHII"), blob, offset
        )
        # Walk the aux entries of this Verneed record.
        aux = offset + aux_off
        for _ in range(_count):
            if aux + entry_size > len(blob):
                break
            _hash, _flags, other, name_off, next_aux = struct.unpack_from(
                endian + ("IHHII" if is64 else "IHHII"), blob, aux
            )
            # name_off indexes the **linked dynstr section**, not the verneed
            # blob; resolve it against that table's offset instead.
            if strtab_off + name_off >= len(data):
                break
            start = strtab_off + name_off
            end = data.index(b"\x00", start)
            name = data[start:end].decode("ascii", "replace")
            if name.startswith("GLIBC_"):
                # Compare numerically: GLIBC_2.34 > GLIBC_2.9.
                def key(text: str) -> tuple[int, ...]:
                    try:
                        return tuple(int(part) for part in text.split("."))
                    except ValueError:
                        return (0,)
                if key(name[len("GLIBC_"):]) > key(largest or "0"):
                    largest = name[len("GLIBC_"):]
            if not next_aux:
                break
            aux += next_aux
        if not _next_off:
            break
        offset += _next_off
    return largest or None


def parse(path: str) -> ElfInfo:
    """Parse one ELF file; raises :class:`NotElf` / :class:`ElfError`."""
    with open(path, "rb") as handle:
        data = handle.read()

    if data[:4] != MAGIC:
        raise NotElf(path)
    if len(data) < 64:
        raise ElfError("truncated ELF header")

    ei_class, ei_data = data[4], data[5]
    if ei_class not in (ELFCLASS32, ELFCLASS64) or ei_data not in (
        ELFDATA2LSB, ELFDATA2MSB
    ):
        raise ElfError(f"unsupported class/endianness: {ei_class}/{ei_data}")
    is64 = ei_class == ELFCLASS64
    endian = "<" if ei_data == ELFDATA2LSB else ">"

    if is64:
        _e_type, e_machine, _ver, _entry, phoff, shoff = struct.unpack_from(
            endian + "HHIQQQ", data, 16
        )
        phentsize, phnum = struct.unpack_from(endian + "HH", data, 54)
        shentsize, shnum = struct.unpack_from(endian + "HH", data, 58)
    else:
        _e_type, e_machine, _ver, _entry, phoff, shoff = struct.unpack_from(
            endian + "HHIIII", data, 16
        )
        phentsize, phnum = struct.unpack_from(endian + "HH", data, 42)
        shentsize, shnum = struct.unpack_from(endian + "HH", data, 46)
    if e_machine not in (0x3E, 0xB7):  # x86-64, aarch64
        raise ElfError(f"unsupported machine: 0x{e_machine:x}")

    info = ElfInfo()

    # Program headers: PT_INTERP.
    for index in range(phnum):
        off = phoff + index * phentsize
        if off + phentsize > len(data):
            break
        if is64:
            p_type, = struct.unpack_from(endian + "I", data, off)
            p_offset, p_size = struct.unpack_from(endian + "QQ", data, off + 8)
        else:
            p_type, = struct.unpack_from(endian + "I", data, off)
            p_offset, p_size = struct.unpack_from(endian + "II", data, off + 4)
        if p_type == PT_INTERP:
            raw = data[p_offset:p_offset + p_size].split(b"\x00")[0]
            info.interpreter = raw.decode("ascii", "replace")

    # Section headers: find SHT_DYNAMIC (and verneed).
    sections = []
    for index in range(shnum):
        off = shoff + index * shentsize
        if off + shentsize > len(data):
            break
        if is64:
            sh_name, sh_type, _flags, _addr, sh_offset, sh_size = \
                struct.unpack_from(endian + "IIQQQQ", data, off)
        else:
            sh_name, sh_type, _flags, _addr, sh_offset, sh_size = \
                struct.unpack_from(endian + "IIIIII", data, off)
        sections.append((sh_type, sh_offset, sh_size))

    dyn_off = dyn_size = None
    for sh_type, sh_offset, sh_size in sections:
        if sh_type == SHT_DYNAMIC:
            dyn_off, dyn_size = sh_offset, sh_size
            break
    if dyn_off is None:
        return info  # e.g. static PIE: no dynamic section, nothing to audit

    # Read the dynamic array first to find the string table.
    entsize = 16 if is64 else 8
    fmt = endian + ("qQ" if is64 else "iI")
    entries = []
    for off in range(dyn_off, dyn_off + dyn_size, entsize):
        if off + entsize > len(data):
            break
        tag, value = struct.unpack_from(fmt, data, off)
        if tag == DT_NULL:
            break
        entries.append((tag, value))

    strtab_off = next((v for t, v in entries if t == DT_STRTAB), None)
    strsz = next((v for t, v in entries if t == DT_STRSZ), 0)
    # DT_STRTAB holds a **virtual address**; for most files the first LOAD
    # maps vaddr 0 to file offset 0 so it doubles as the file offset, but
    # position-dependent bundles (e.g. WPS's ofd2pdf/libgmp.so.3 at base
    # 0x3f42200000) do not. Convert vaddr -> file offset via the program
    # headers so string reads never depend on that coincidence.
    strtab_off = _vaddr_to_offset(data, phoff, phnum, phentsize, is64,
                                  endian, strtab_off)

    def cstring(offset: int) -> str:
        if strtab_off is None or offset >= strsz:
            return ""
        start = strtab_off + offset
        end = data.index(b"\x00", start)
        return data[start:end].decode("utf-8", "replace")

    for tag, value in entries:
        if tag == DT_NEEDED:
            info.needed.append(cstring(value))
        elif tag == DT_SONAME:
            info.soname = cstring(value)
        elif tag == DT_RPATH:
            info.rpath = cstring(value)
        elif tag == DT_RUNPATH:
            info.runpath = cstring(value)

    info.glibc_max = _read_verneed(
        data, iter(sections), is64, endian, strtab_off
    )
    return info
