"""``strip`` — pre-pack processing (ELF strip + keep .dbg + drop .la)."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from yuer import strip as stripper

HAVE_TOOLS = bool(shutil.which("strip") and shutil.which("objcopy"))
HAVE_GCC = bool(shutil.which("gcc"))

SOURCE = "int main(void){return 0;}\n"


class StripTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.stage = os.path.join(self._tmp.name, "stage")
        os.makedirs(os.path.join(self.stage, "usr/bin"))
        self.script = os.path.join(self.stage, "usr/bin/script.sh")
        with open(self.script, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\necho hi\n")
        os.chmod(self.script, 0o755)

    def _add_elf(self) -> str:
        if not HAVE_GCC:
            self.skipTest("requires gcc to compile an ELF with debug info")
        csrc = os.path.join(self._tmp.name, "prog.c")
        with open(csrc, "w", encoding="utf-8") as fh:
            fh.write(SOURCE)
        dst = os.path.join(self.stage, "usr/bin/prog")
        import subprocess

        subprocess.run(
            ["gcc", "-g", "-O0", "-o", dst, csrc], check=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        os.chmod(dst, 0o755)
        return dst

    def test_non_elf_untouched(self) -> None:
        report = stripper.process(self.stage)
        self.assertEqual(report.elf, 0)
        self.assertEqual(report.dbg, 0)
        with open(self.script, "rb") as fh:
            self.assertTrue(fh.read().startswith(b"#!/bin/sh"))

    def test_la_removed(self) -> None:
        la = os.path.join(self.stage, "usr/lib/demo.la")
        os.makedirs(os.path.dirname(la))
        with open(la, "w", encoding="utf-8") as fh:
            fh.write("libdir='/usr/lib'\n")
        report = stripper.process(self.stage)
        self.assertEqual(report.la, 1)
        self.assertFalse(os.path.exists(la))

    def test_la_symlink_removed_with_target(self) -> None:
        # libtool installs ``libdemo.la -> libdemo16.la`` alongside the real
        # ``libdemo16.la``; dropping only the file leaves a dangling link
        # (libpng 1.6.58 hit this: install verification V4, 2026-12-24).
        libdir = os.path.join(self.stage, "usr/lib")
        os.makedirs(libdir, exist_ok=True)
        target = os.path.join(libdir, "libdemo16.la")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("libdir='/usr/lib'\n")
        link = os.path.join(libdir, "libdemo.la")
        os.symlink("libdemo16.la", link)
        # a symlink that is not a .la must stay untouched
        other = os.path.join(libdir, "libdemo.so")
        os.symlink("libdemo.so.16", other)

        report = stripper.process(self.stage)
        self.assertEqual(report.la, 2)
        self.assertFalse(os.path.lexists(target))
        self.assertFalse(os.path.lexists(link))
        self.assertTrue(os.path.islink(other))

    @unittest.skipUnless(HAVE_TOOLS, "requires binutils strip/objcopy")
    def test_elf_stripped_without_dbg(self) -> None:
        prog = self._add_elf()
        before = os.path.getsize(prog)
        report = stripper.process(self.stage)
        self.assertEqual(report.elf, 1)
        self.assertEqual(report.dbg, 0)
        self.assertFalse(os.path.exists(prog + ".dbg"))
        self.assertLess(os.path.getsize(prog), before)
        # the dynamic symbol table must be kept (backtrace / nm -D depend on it)
        readelf = shutil.which("readelf")
        if readelf:
            import subprocess

            out = subprocess.run(
                [readelf, "-S", prog], capture_output=True, text=True
            ).stdout
            self.assertIn(".dynsym", out)
            self.assertNotIn(".gnu_debuglink", out)

    @unittest.skipUnless(HAVE_TOOLS, "requires binutils strip/objcopy")
    def test_keep_debug_optin(self) -> None:
        prog = self._add_elf()
        report = stripper.process(self.stage, keep_debug=True)
        self.assertEqual(report.elf, 1)
        self.assertEqual(report.dbg, 1)
        self.assertTrue(os.path.isfile(prog + ".dbg"))
        readelf = shutil.which("readelf")
        if readelf:
            import subprocess

            out = subprocess.run(
                [readelf, "-S", prog], capture_output=True, text=True
            ).stdout
            self.assertIn(".gnu_debuglink", out)

    @unittest.skipUnless(HAVE_TOOLS, "requires binutils strip/objcopy")
    def test_idempotent(self) -> None:
        self._add_elf()
        first = stripper.process(self.stage, keep_debug=True)
        self.assertEqual(first.elf, 1)
        second = stripper.process(self.stage, keep_debug=True)
        self.assertEqual(second.elf, 0)
        self.assertGreaterEqual(second.skipped_done, 1)

    @unittest.skipUnless(
        HAVE_TOOLS and shutil.which("gcc") and shutil.which("ar"),
        "requires gcc + ar + binutils",
    )
    def test_static_library_strip_is_deterministic(self) -> None:
        """`.a` member header mtimes must be pinned to 0, otherwise repeated packs always differ.

        An LFS-built binutils does not enable deterministic archives by default; without `-D` every strip
        stamps member mtimes with the current time, making the same `.a` keep replacing.
        """
        import hashlib
        import subprocess

        obj = os.path.join(self._tmp.name, "x.o")
        csrc = os.path.join(self._tmp.name, "x.c")
        with open(csrc, "w", encoding="utf-8") as fh:
            fh.write("int f(void){return 1;}\n")
        subprocess.run(["gcc", "-g", "-c", csrc, "-o", obj], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        lib = os.path.join(self.stage, "usr/lib/libx.a")
        os.makedirs(os.path.dirname(lib))
        subprocess.run(["ar", "rcs", lib, obj], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        first = stripper.process(self.stage)
        self.assertEqual(first.ar, 1)
        with open(lib, "rb") as fh:
            digest_a = hashlib.sha256(fh.read()).hexdigest()
        mtime_a = os.stat(lib).st_mtime_ns

        second = stripper.process(self.stage)
        self.assertEqual(second.ar, 0, "unchanged content must not count as a rewrite")
        self.assertEqual(second.unchanged, 1)
        with open(lib, "rb") as fh:
            digest_b = hashlib.sha256(fh.read()).hexdigest()

        self.assertEqual(digest_a, digest_b, "repeated strip produced different bytes")
        self.assertEqual(
            mtime_a,
            os.stat(lib).st_mtime_ns,
            "mtime rewritten although content unchanged (makes tar bytes drift)",
        )
        # the ar member header mtime field (12 bytes from offset 16) must be 0
        with open(lib, "rb") as fh:
            head = fh.read(80)
        self.assertEqual(head[16:28].strip(), b"0")

    @unittest.skipUnless(HAVE_TOOLS and HAVE_GCC, "requires gcc + binutils")
    def test_elf_mtime_preserved_when_unchanged(self) -> None:
        """Re-processing an already-stripped ELF must have zero side effects: neither content nor mtime moves.

        When ``pack`` runs without ``SOURCE_DATE_EPOCH`` it writes mtimes into the tar; strip rewriting
        the file each time makes two consecutive packs of the same tree differ (measured on glibc, 2026-12-12).
        """
        prog = self._add_elf()
        first = stripper.process(self.stage)
        self.assertEqual(first.elf, 1)
        mtime_a = os.stat(prog).st_mtime_ns
        size_a = os.stat(prog).st_size

        second = stripper.process(self.stage)
        self.assertEqual(second.elf, 0)
        self.assertEqual(second.unchanged, 1)
        self.assertEqual(os.stat(prog).st_size, size_a)
        self.assertEqual(os.stat(prog).st_mtime_ns, mtime_a)

    def test_db_file_not_treated_as_elf(self) -> None:
        dbg = os.path.join(self.stage, "usr/bin/prog.dbg")
        with open(dbg, "wb") as fh:
            fh.write(b"\x7fELF" + b"\x00" * 60)
        report = stripper.process(self.stage)
        self.assertEqual(report.elf, 0)
        self.assertEqual(report.dbg, 0)


if __name__ == "__main__":
    unittest.main()
