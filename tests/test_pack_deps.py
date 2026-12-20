"""pack-deps: scan a stage's ELF DT_NEEDED -> yuer pack's --class/--depends.

Covers: ELF parsing (real binaries), stage scanning and self-dependency exclusion, ledger .so->package mapping,
list layer->class, end-to-end argument generation and output format, --exclude/--list-deps.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "pack-deps.py")

# a real ELF for tests: python itself (always dynamically linked on Linux)
REAL_ELF = sys.executable


def _load():
    spec = importlib.util.spec_from_file_location("pack_deps", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


class ElfDynTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.m = _load()

    def test_reads_needed_from_real_binary(self) -> None:
        needed, _soname = self.m.elf_dyn(REAL_ELF)
        self.assertTrue(needed, f"{REAL_ELF} should have DT_NEEDED")
        self.assertTrue(all(isinstance(s, str) and s for s in needed))

    def test_non_elf_returns_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "script.sh")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\necho hi\n")
            self.assertEqual(self.m.elf_dyn(p), ([], None))

    def test_missing_file_returns_empty(self) -> None:
        self.assertEqual(self.m.elf_dyn("/nonexistent/xyz"), ([], None))


class ScanStageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.m = _load()

    def test_collects_needed_and_own(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = os.path.join(tmp, "demo-1.0")
            bindir = os.path.join(stage, "usr", "bin")
            libdir = os.path.join(stage, "usr", "lib")
            os.makedirs(bindir)
            os.makedirs(libdir)
            shutil.copy(REAL_ELF, os.path.join(bindir, "tool"))
            # a fake non-ELF .so: goes into own but produces no needed
            with open(os.path.join(libdir, "libfake.so.1"), "w") as fh:
                fh.write("x")
            needed, own, elf = self.m.scan_stage(stage)
            self.assertGreaterEqual(elf, 1)
            self.assertIn("tool", own)
            self.assertIn("libfake.so.1", own)
            self.assertTrue(needed)

    def test_empty_stage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = os.path.join(tmp, "empty-1.0")
            os.makedirs(stage)
            needed, own, elf = self.m.scan_stage(stage)
            self.assertEqual((needed, own, elf), (set(), set(), 0))


class LedgerMapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.m = _load()

    def _root_with_ledger(self, tmp: str) -> str:
        d = os.path.join(tmp, "var", "lib", "yuer")
        os.makedirs(d)
        db = {
            "schema": 2,
            "packages": {
                "glibc": {"files": [
                    {"path": "usr/lib/libc.so.6", "kind": "file"},
                    {"path": "usr/lib/ld-linux-x86-64.so.2", "kind": "link"},
                ]},
                "libtasn1": {"files": [
                    {"path": "usr/lib/libtasn1.so.6.2.1", "kind": "file"},
                    {"path": "usr/lib/libtasn1.so.6", "kind": "link"},
                ]},
                "bash": {"files": [{"path": "usr/bin/bash", "kind": "file"}]},
            },
        }
        with open(os.path.join(d, "pkgdb.json"), "w", encoding="utf-8") as fh:
            json.dump(db, fh)
        return tmp

    def test_maps_so_basename_to_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root_with_ledger(tmp)
            m = self.m.so_map(root)
            self.assertEqual(m.get("libc.so.6"), "glibc")
            self.assertEqual(m.get("libtasn1.so.6"), "libtasn1")
            self.assertEqual(m.get("libtasn1.so.6.2.1"), "libtasn1")
            # non-.so entries do not enter the mapping
            self.assertNotIn("bash", m)

    def test_missing_ledger_returns_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.m.so_map(tmp), {})


class ListParseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.m = _load()

    _LIST = """# test list
 [system-base]
  base-libc | Glibc | core-min | Y | none | pkg+lib | x | - | none | c lib
  base-math | MPFR | core-min | Y | none | lib | x | GMP | none | math
 [system-runtime]
  rt-trust | Make-ca | core-min | Y | none | pkg | x | Bash,P11-kit | none | trust
  ports-app | Curl | ports | Y | none | pkg | x | OpenSSL,Zlib | none | dl
"""

    def test_parses_layer_and_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "list.md")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(self._LIST)
            rows = self.m.load_list(p)
            self.assertEqual(rows["glibc"]["layer"], "core-min")
            self.assertEqual(rows["glibc"]["deps"], [])
            self.assertEqual(rows["mpfr"]["deps"], ["GMP"])
            self.assertEqual(rows["make-ca"]["deps"], ["Bash", "P11-kit"])
            self.assertEqual(rows["curl"]["layer"], "ports")

    def test_missing_file_returns_empty(self) -> None:
        self.assertEqual(self.m.load_list("/nonexistent/list.md"), {})

    def test_layer_to_class(self) -> None:
        self.assertEqual(self.m.layer_to_class("ports"), "port")
        for layer in ("core-host", "core-build", "core-min",
                      "core-standard", "core-optional"):
            self.assertEqual(self.m.layer_to_class(layer), "core")
        self.assertEqual(self.m.layer_to_class(None), "core")


class BuildArgsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.m = _load()

    def _fixture(self, tmp: str) -> tuple[str, str, str]:
        """Build a fixture (real ELF stage) + ledger + list; return (stage, root, list_path)."""
        stage = os.path.join(tmp, "glibc-2.44")
        os.makedirs(os.path.join(stage, "usr", "bin"))
        shutil.copy(REAL_ELF, os.path.join(stage, "usr", "bin", "tool"))

        root = tmp
        d = os.path.join(root, "var", "lib", "yuer")
        os.makedirs(d)
        needed, _ = self.m.elf_dyn(REAL_ELF)
        pkgs = {"glibc": {"files": [
            {"path": f"usr/lib/{n}", "kind": "file"} for n in needed
        ]}}
        with open(os.path.join(d, "pkgdb.json"), "w", encoding="utf-8") as fh:
            json.dump({"schema": 2, "packages": pkgs}, fh)

        lp = os.path.join(tmp, "list.md")
        with open(lp, "w", encoding="utf-8") as fh:
            fh.write(" [g]\n  base-libc | Glibc | core-min | Y | none | pkg |"
                     " x | - | none | c\n")
        return stage, root, lp

    def test_class_from_list_and_depends_from_elf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage, root, lp = self._fixture(tmp)
            info = self.m.build_args(stage, root, lp, None, set(), False)
            self.assertEqual(info["class"], "core")
            self.assertEqual(info["layer"], "core-min")
            self.assertIn("glibc", info["depends"])
            self.assertTrue(info["listed"])

    def test_exclude_removes_dependency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage, root, lp = self._fixture(tmp)
            info = self.m.build_args(stage, root, lp, None, {"glibc"}, False)
            self.assertNotIn("glibc", info["depends"])

    def test_unlisted_package_defaults_port(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = os.path.join(tmp, "foo-1.0")
            os.makedirs(stage)
            info = self.m.build_args(stage, tmp, None, None, set(), False)
            self.assertEqual(info["class"], "port")
            self.assertFalse(info["listed"])
            self.assertEqual(info["depends"], [])

    def test_class_override_wins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage, root, lp = self._fixture(tmp)
            info = self.m.build_args(stage, root, lp, "port", set(), False)
            self.assertEqual(info["class"], "port")

    def test_list_deps_merged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage, root, lp = self._fixture(tmp)
            info = self.m.build_args(stage, root, lp, None, set(), True)
            # Glibc deps are "-" in the list so folding changes nothing; the merge logic is covered by the Make-ca row
            self.assertIn("glibc", info["depends"])

    def test_missing_stage_raises(self) -> None:
        with self.assertRaises(SystemExit):
            self.m.build_args("/nonexistent/x-1.0", "/", None, None, set(), False)


class MainOutputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.m = _load()

    def test_output_is_single_line_of_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = os.path.join(tmp, "glibc-2.44")
            os.makedirs(os.path.join(stage, "usr", "bin"))
            shutil.copy(REAL_ELF, os.path.join(stage, "usr", "bin", "tool"))
            d = os.path.join(tmp, "var", "lib", "yuer")
            os.makedirs(d)
            needed, _ = self.m.elf_dyn(REAL_ELF)
            with open(os.path.join(d, "pkgdb.json"), "w", encoding="utf-8") as fh:
                json.dump({"schema": 2, "packages": {"glibc": {"files": [
                    {"path": f"usr/lib/{n}", "kind": "file"} for n in needed
                ]}}}, fh)
            lp = os.path.join(tmp, "list.md")
            with open(lp, "w", encoding="utf-8") as fh:
                fh.write(" [g]\n  base-libc | Glibc | core-min | Y | none | pkg |"
                         " x | - | none | c\n")

            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = self.m.main([stage, "--root", tmp, "--list", lp])
            self.assertEqual(rc, 0)
            line = out.getvalue().strip()
            self.assertTrue(line.startswith("--class core"), line)
            self.assertIn("--depends ", line)
            # must not carry quotes: $(...) expansion keeps them literal
            self.assertNotIn('"', line)
            self.assertNotIn("\n", line)
            # warnings go to stderr, keeping the argument line clean
            self.assertEqual(err.getvalue().strip(), "")

    def test_json_mode_carries_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = os.path.join(tmp, "foo-1.0")
            os.makedirs(stage)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = self.m.main([stage, "--root", tmp, "--json"])
            self.assertEqual(rc, 3)          # no ELF
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["class"], "port")
            self.assertTrue(payload["warnings"])

    def test_no_elf_with_list_deps_is_hint_not_empty_warning(self) -> None:
        """With --list-deps folding deps in, "--depends is empty" must no longer be reported."""
        with tempfile.TemporaryDirectory() as tmp:
            stage = os.path.join(tmp, "make-ca-1.16.1")
            os.makedirs(stage)
            lp = os.path.join(tmp, "list.md")
            with open(lp, "w", encoding="utf-8") as fh:
                fh.write(" [g]\n  rt-trust | Make-ca | core-min | Y | none | pkg |"
                         " x | Bash,P11-kit | none | t\n")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = self.m.main([stage, "--root", tmp, "--list", lp,
                                  "--list-deps"])
            self.assertEqual(rc, 0)          # has list deps -> success
            self.assertIn("--depends bash,p11-kit", out.getvalue())
            self.assertIn("note", err.getvalue())
            self.assertNotIn("is empty", err.getvalue())

    def test_no_elf_without_list_deps_warns_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = os.path.join(tmp, "foo-1.0")
            os.makedirs(stage)
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(err):
                rc = self.m.main([stage, "--root", tmp])
            self.assertEqual(rc, 3)
            self.assertIn("--depends is empty", err.getvalue())


if __name__ == "__main__":
    unittest.main()
