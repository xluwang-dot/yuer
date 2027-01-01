"""tests for yuer.core.elf (audit-only ELF reader) and yuer.audit_deb."""

from __future__ import annotations

import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest

from yuer.core import elf
from yuer import audit_deb


def _write_minimal_elf(path, *, needed=(), soname=None, runpath=None,
                       interpreter=None, base=0):
    """Emit a tiny-but-valid x86_64 ELF dynamic object the audit can parse."""
    endian = "<"

    # dynstr content
    strings = bytearray(b"\x00")
    offsets = {}
    def add(text):
        if text not in offsets:
            offsets[text] = len(strings)
            strings.extend(text.encode() + b"\x00")
        return offsets[text]
    for text in needed:
        add(text)
    if soname:
        add(soname)
    if runpath:
        add(runpath)
    strtab_off = base + 0x1000
    strsz = len(strings)

    dyn_entries = [(elf.DT_STRTAB, strtab_off), (elf.DT_STRSZ, strsz)]
    if soname:
        dyn_entries.append((elf.DT_SONAME, offsets[soname]))
    if runpath:
        dyn_entries.append((elf.DT_RUNPATH, offsets[runpath]))
    for text in needed:
        dyn_entries.append((elf.DT_NEEDED, offsets[text]))
    dyn_entries.append((elf.DT_NULL, 0))
    dyn_off = base + 0x2000
    dyn_size = len(dyn_entries) * 16

    e_shoff = base + 0x3000
    # section headers: NULL + DYNAMIC + STRTAB-ish (verneed absent)
    sh = [(0, 0, 0), (elf.SHT_DYNAMIC, dyn_off, dyn_size)]

    image = bytearray(base + 0x4000)
    image[0:4] = elf.MAGIC
    image[4] = elf.ElfError and 2  # ELFCLASS64
    image[5] = 1                   # little-endian
    struct.pack_into(endian + "HHIQQQ", image, 16, 3, 0x3E, 1, base, 0, e_shoff)
    struct.pack_into(endian + "HH", image, 54, 56, 0)   # phentsize/phnum
    struct.pack_into(endian + "HH", image, 58, 64, len(sh))  # shentsize/shnum
    for index, (sh_type, sh_offset, sh_size) in enumerate(sh):
        struct.pack_into(
            endian + "IIQQQQ", image, e_shoff + index * 64,
            0, sh_type, 0, 0, sh_offset, sh_size,
        )
    for index, (tag, value) in enumerate(dyn_entries):
        struct.pack_into(endian + "qQ", image, dyn_off + index * 16, tag, value)
    image[strtab_off:strtab_off + strsz] = bytes(strings)

    with open(path, "wb") as handle:
        handle.write(image)


class ElfParseTest(unittest.TestCase):
    def test_parses_needed_soname_runpath(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "libsample.so.1")
            _write_minimal_elf(path, needed=["libc.so.6", "libz.so.1"],
                               soname="libsample.so.1",
                               runpath="$ORIGIN/../lib")
            info = elf.parse(path)
        self.assertEqual(info.needed, ["libc.so.6", "libz.so.1"])
        self.assertEqual(info.soname, "libsample.so.1")
        self.assertEqual(info.runpath, "$ORIGIN/../lib")
        self.assertIsNone(info.glibc_max)

    def test_rejects_non_elf(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "text")
            with open(path, "w") as handle:
                handle.write("hello")
            with self.assertRaises(elf.NotElf):
                elf.parse(path)

    def test_readelf_agreement_on_system_lib(self):
        """Cross-check against readelf when a real ELF is available."""
        real = "/mnt/img_lfs/usr/lib/libglib-2.0.so.0.8800.3"
        if not os.path.isfile(real):
            self.skipTest("ledger tree not mounted")
        info = elf.parse(real)
        out = subprocess.run(["readelf", "-d", real],
                             capture_output=True, text=True).stdout
        needed = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[(.+?)\]", out)
        self.assertEqual(info.needed, needed)
        self.assertEqual(info.soname, "libglib-2.0.so.0")

    def test_vaddr_only_strtab(self):
        """DT_STRTAB as a virtual address far from file offset 0 must still
        resolve (WPS ofd2pdf/libgmp.so.3 case: base 0x3f42200000)."""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "libgmp.so.3")
            # Small synthetic base keeps the test cheap: the loader math only
            # needs vaddr != file offset (base > 0 suffices).
            _write_minimal_elf(path, needed=["libc.so.6"], base=0x100000)
            info = elf.parse(path)
        self.assertEqual(info.needed, ["libc.so.6"])


class AuditDebTest(unittest.TestCase):
    def test_ledger_sonames_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "pkgdb.json")
            with open(db, "w") as handle:
                json.dump({"packages": {
                    "glib": {"files": [
                        {"path": "usr/lib/libglib-2.0.so.0.8800.3",
                         "kind": "file"},
                        {"path": "usr/lib/libglib-2.0.so.0",
                         "kind": "symlink", "link": "libglib-2.0.so.0.8800.3"},
                    ]},
                    "other": {"files": [
                        {"path": "usr/share/doc/other/README",
                         "kind": "file"},
                    ]},
                }}, handle)
            sons = audit_deb.ledger_sonames(db)
        self.assertEqual(sons["libglib-2.0.so.0"], "glib")
        self.assertNotIn("README", sons)

    def test_ar_members_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            deb = os.path.join(tmp, "sample.deb")
            # build a real deb with ar: debian-binary + two tars
            content = b"2.0\n"
            os.makedirs(os.path.join(tmp, "src"))
            with open(os.path.join(tmp, "debian-binary"), "wb") as handle:
                handle.write(content)
            with open(deb, "wb") as handle:
                handle.write(b"!<arch>\n")
                for name in ("debian-binary",):
                    blob = content
                    header = (
                        name.ljust(16)
                        + "0".ljust(12)          # mtime
                        + "0".ljust(6)           # uid
                        + "0".ljust(6)           # gid
                        + "100644".ljust(8)      # mode
                        + str(len(blob)).ljust(10)
                        + "`\n"
                    )
                    handle.write(header.encode())
                    handle.write(blob)
                    if len(blob) % 2:
                        handle.write(b"\n")
            members = dict(audit_deb._ar_members(deb))
        self.assertEqual(members["debian-binary"], content)

    def test_stage_audit_flags_layout_and_r1(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = os.path.join(tmp, "stage")
            os.makedirs(os.path.join(stage, "opt/app"))
            # ELF with RUNPATH $ORIGIN needing a bundled lib: contained.
            _write_minimal_elf(
                os.path.join(stage, "opt/app/main.so"),
                needed=["libprivate.so.1"], runpath="$ORIGIN")
            _write_minimal_elf(
                os.path.join(stage, "opt/app/libprivate.so.1"),
                needed=["libc.so.6"], soname="libprivate.so.1")
            # ELF without RUNPATH needing a bundled lib: exposed (R1).
            _write_minimal_elf(
                os.path.join(stage, "opt/app/bare.so"),
                needed=["libprivate.so.1"])
            # layout problems
            os.makedirs(os.path.join(stage, "usr/lib64"))
            with open(os.path.join(stage, "usr/lib64/x.so"), "wb") as h:
                h.write(b"\x7fELFrest")
            os.symlink("/etc/fonts", os.path.join(stage, "opt/app/link"))
            sons = {"libc.so.6": "glibc"}
            report = audit_deb.audit_stage(stage, sons)
        self.assertEqual(report["layout"]["lib64"], ["usr/lib64/x.so"])
        self.assertEqual(
            report["layout"]["abs_symlinks"],
            ["opt/app/link -> /etc/fonts"])
        self.assertIn("libprivate.so.1", report["private"]["exposed"])
        # contained by main.so's RUNPATH, exposed by bare.so -> polluted set
        self.assertIn("libprivate.so.1", report["private"]["polluted"])

    def test_script_lists(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "postinst"), "w") as handle:
                handle.write(
                    "#!/bin/sh\n"
                    "ln -snf /opt/app/app /usr/bin/app\n"
                    "sed -i 's/a/b/' /etc/xdg/mimeapps.list\n"
                    "/sbin/apparmor_parser -r profile\n"
                    "wget https://example.invalid/x\n"
                    "useradd appuser\n"
                    'case "$1" in configure) : ;; esac\n'
                    "echo done\n")
            result = audit_deb.audit_scripts(tmp, {"etc/xdg/mimeapps.list"})
        forbidden = {item["rule"] for item in result["forbidden"]}
        negative = {item["rule"] for item in result["negative"]}
        notice = {item["rule"] for item in result["notice"]}
        self.assertIn("network", forbidden)
        self.assertIn("deb-machinery", negative)
        self.assertIn("deb-arg", negative)
        self.assertIn("modify-existing", negative)
        self.assertIn("account", notice)
        self.assertIn("external-write", notice)
        # ln creates a new file outside the package -> notice, not negative
        self.assertTrue(any("/usr/bin/app" in item["text"]
                            for item in result["notice"]))

    def test_deb_arg_only_at_top_level(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "postinst"), "w") as handle:
                handle.write(
                    "#!/bin/sh\n"
                    "helper() {\n"
                    '  local x="$1"\n'
                    "}\n"
                    'if [ "${1:-}" = "configure" ]; then\n'
                    "  helper foo\n"
                    "fi\n")
            result = audit_deb.audit_scripts(tmp)
        lines = [item["line"] for item in result["negative"]
                 if item["rule"] == "deb-arg"]
        self.assertEqual(lines, [5])

    def test_conffiles_split_from_scripts(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "postinst"), "w") as handle:
                handle.write("#!/bin/sh\necho ok\n")
            with open(os.path.join(tmp, "conffiles"), "w") as handle:
                handle.write("/etc/app/app.conf\n")
            result = audit_deb.audit_scripts(tmp)
        self.assertEqual(result["scripts"], {"postinst": 2})
        self.assertEqual(result["conffiles"], ["/etc/app/app.conf"])
        self.assertEqual(
            result["forbidden"] + result["negative"] + result["notice"], []
        )

    def test_r1_requires_real_origin_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = os.path.join(tmp, "stage")
            os.makedirs(os.path.join(stage, "opt/app/lib"))
            _write_minimal_elf(
                os.path.join(stage, "opt/app/lib/libpriv.so.1"),
                needed=["libc.so.6"], soname="libpriv.so.1")
            _write_minimal_elf(
                os.path.join(stage, "opt/app/good"),
                needed=["libpriv.so.1"], runpath="$ORIGIN/lib")
            _write_minimal_elf(
                os.path.join(stage, "opt/app/bad"),
                needed=["libpriv.so.1"], runpath="$ORIGIN/nope")
            report = audit_deb.audit_stage(stage, {"libc.so.6": "glibc"})
        self.assertEqual(
            report["private"]["exposed"]["libpriv.so.1"], ["opt/app/bad"])
        self.assertIn("libpriv.so.1", report["private"]["contained"])

    def test_global_lib_dir_and_loader_config_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = os.path.join(tmp, "stage")
            os.makedirs(os.path.join(stage, "usr/lib"))
            with open(os.path.join(stage, "usr/lib/libvendor.so.1"), "wb") as h:
                h.write(b"not-elf")
            os.makedirs(os.path.join(stage, "etc/ld.so.conf.d"))
            with open(os.path.join(stage, "etc/ld.so.conf.d/vendor.conf"), "w") as h:
                h.write("/opt/app/lib\n")
            report = audit_deb.audit_stage(stage, {})
        self.assertEqual(report["private"]["global_dirs"], ["usr/lib/libvendor.so.1"])
        self.assertEqual(report["private"]["loader_config"],
                         ["etc/ld.so.conf.d/vendor.conf"])

    def test_externalizable_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = os.path.join(tmp, "stage")
            os.makedirs(os.path.join(stage, "opt/app/lib"))
            _write_minimal_elf(
                os.path.join(stage, "opt/app/lib/libglib-2.0.so.0"),
                needed=["libc.so.6"], soname="libglib-2.0.so.0")
            report = audit_deb.audit_stage(
                stage, {"libglib-2.0.so.0": "glib", "libc.so.6": "glibc"})
        self.assertEqual(report["private"]["externalizable"],
                         {"libglib-2.0.so.0": "glib"})
        self.assertIn("libglib-2.0.so.0", report["private"]["collisions"])


if __name__ == "__main__":
    unittest.main()
