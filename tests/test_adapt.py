"""tests for yuer.adapt — .deb adaptation (stage, fixes, scripts, pack)."""

from __future__ import annotations

import contextlib
import gzip
import io
import json
import os
import struct
import tarfile
import tempfile
import unittest
from unittest import mock

from yuer import adapt, cli
from yuer.core import chunfile, elf


def _minimal_elf(path, *, needed=(), soname=None, runpath=None):
    """A tiny ELF dynamic object the parser understands (same shape as
    tests/test_audit_deb._write_minimal_elf)."""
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
    strtab_off = 0x1000
    dyn_entries = [(elf.DT_STRTAB, strtab_off), (elf.DT_STRSZ, len(strings))]
    if soname:
        dyn_entries.append((elf.DT_SONAME, offsets[soname]))
    if runpath:
        dyn_entries.append((elf.DT_RUNPATH, offsets[runpath]))
    for text in needed:
        dyn_entries.append((elf.DT_NEEDED, offsets[text]))
    dyn_entries.append((elf.DT_NULL, 0))
    dyn_off = 0x2000
    e_shoff = 0x3000
    sh = [(0, 0, 0), (elf.SHT_DYNAMIC, dyn_off, len(dyn_entries) * 16)]
    image = bytearray(0x4000)
    image[0:4] = elf.MAGIC
    image[4] = 2
    image[5] = 1
    struct.pack_into("<HHIQQQ", image, 16, 3, 0x3E, 1, 0, 0, e_shoff)
    struct.pack_into("<HH", image, 54, 56, 0)
    struct.pack_into("<HH", image, 58, 64, len(sh))
    for index, (sh_type, sh_offset, sh_size) in enumerate(sh):
        struct.pack_into(
            "<IIQQQQ", image, e_shoff + index * 64,
            0, sh_type, 0, 0, sh_offset, sh_size,
        )
    for index, (tag, value) in enumerate(dyn_entries):
        struct.pack_into("<qQ", image, dyn_off + index * 16, tag, value)
    image[strtab_off:strtab_off + len(strings)] = bytes(strings)
    with open(path, "wb") as handle:
        handle.write(image)


def _tar_gz(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        for rel, data in entries.items():
            info = tarfile.TarInfo(rel)
            info.size = len(data)
            info.mode = 0o644
            info.uid = info.gid = 0
            archive.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _ar_entry(name: str, blob: bytes) -> bytes:
    header = (
        name.ljust(16)
        + "0".ljust(12)
        + "0".ljust(6)
        + "0".ljust(6)
        + "100644".ljust(8)
        + str(len(blob)).ljust(10)
        + "`\n"
    ).encode()
    pad = b"\n" if len(blob) % 2 else b""
    return header + blob + pad


def _build_deb(path: str, *, control: dict[str, str], scripts: dict[str, bytes],
               files: dict[str, bytes]) -> None:
    control_doc = "".join(f"{key}: {value}\n" for key, value in control.items()).encode()
    control_entries = {"control": control_doc}
    control_entries.update({name: data for name, data in scripts.items()})
    data = _tar_gz(files)
    with open(path, "wb") as handle:
        handle.write(b"!<arch>\n")
        handle.write(_ar_entry("debian-binary", b"2.0\n"))
        handle.write(_ar_entry("control.tar.gz", _tar_gz(control_entries)))
        handle.write(_ar_entry("data.tar.gz", data))


def _write_ledger(path: str) -> None:
    doc = {
        "packages": {
            "glibc": {"files": [{"path": "usr/lib/libc.so.6", "kind": "file"}]},
        }
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle)


class AdaptDebTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="yuer-adapt-")
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.ledger = os.path.join(self.base, "pkgdb.json")
        _write_ledger(self.ledger)

    def _deb(self, name: str, *, files=None, scripts=None,
             version="1.2.3") -> str:
        path = os.path.join(self.base, name)
        control = {"Package": "demo", "Version": version,
                   "Architecture": "amd64"}
        _build_deb(
            path,
            control=control,
            scripts=scripts or {},
            files=files if files is not None else {"opt/demo/data.txt": b"x"},
        )
        return path

    def test_clean_package_ships_script_with_set_arg_and_packs(self) -> None:
        deb = self._deb(
            "demo.deb",
            scripts={
                "postinst": b"#!/bin/sh\n"
                            b'if [ "$1" = "configure" ]; then\n'
                            b"  echo configured\n"
                            b"fi\n",
            },
        )
        work = os.path.join(self.base, "work")
        result = adapt.adapt_deb(
            deb, work=work, ledger=self.ledger, fix=True, pack=True, release=1,
            class_="port", out_dir=os.path.join(self.base, "out"),
        )
        self.assertEqual(result["blockers"], [])
        self.assertIn("usr/share/yuer/actions/demo/postinstall.sh",
                      result["shipped_scripts"])
        script = os.path.join(
            result["stage"], "usr/share/yuer/actions/demo/postinstall.sh"
        )
        with open(script, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("set -- configure", text)
        self.assertTrue(text.startswith("#!/bin/sh"))
        packed = result["packed"]
        self.assertTrue(packed.endswith(".chun"))
        with chunfile.open_archive(packed) as archive:
            doc = json.loads(archive.extractfile("manifest.json").read())
            names = archive.getnames()
        self.assertEqual(doc["name"], "demo")
        self.assertEqual(doc["version"], "1.2.3")
        self.assertEqual(doc["release"], 1)
        self.assertEqual(doc["arch"], "x86_64")
        self.assertIn("data/usr/share/yuer/actions/demo/postinstall.sh", names)

    def test_forbidden_script_blocks_shipping_and_pack(self) -> None:
        deb = self._deb(
            "bad.deb",
            scripts={"postinst": b"#!/bin/sh\nwget http://example.invalid/x\n"},
        )
        result = adapt.adapt_deb(
            deb, work=os.path.join(self.base, "work"), ledger=self.ledger,
            fix=True, pack=True, release=1,
            out_dir=os.path.join(self.base, "out"),
        )
        self.assertEqual(result["shipped_scripts"], [])
        self.assertTrue(any("postinst" in item for item in result["blockers"]))
        self.assertIsNone(result["packed"])

    def test_absolute_symlink_rewritten_relative(self) -> None:
        stage = os.path.join(self.base, "stage")
        os.makedirs(os.path.join(stage, "etc/fonts/conf.d"))
        os.makedirs(os.path.join(stage, "etc/fonts/conf.avail"))
        with open(os.path.join(stage, "etc/fonts/conf.avail/40-wps.conf"), "w") as h:
            h.write("<fontconfig/>")
        os.symlink(
            "/etc/fonts/conf.avail/40-wps.conf",
            os.path.join(stage, "etc/fonts/conf.d/40-wps.conf"),
        )
        report = {"layout": {"abs_symlinks": [
            "etc/fonts/conf.d/40-wps.conf -> /etc/fonts/conf.avail/40-wps.conf",
        ]}}
        changes: list[str] = []
        blockers: list[str] = []
        changed = adapt._fix_absolute_symlinks(stage, report, changes, blockers)
        self.assertTrue(changed)
        link = os.path.join(stage, "etc/fonts/conf.d/40-wps.conf")
        self.assertEqual(os.readlink(link), "../conf.avail/40-wps.conf")
        self.assertEqual(blockers, [])

    def test_dangling_symlinks_dropped_unless_ledger_owned(self) -> None:
        stage = os.path.join(self.base, "stage")
        os.makedirs(os.path.join(stage, "opt/demo"))
        os.symlink("libbz2.so.1.0.4", os.path.join(stage, "opt/demo/libbz2.so"))
        os.symlink("../../usr/lib/libbar.so.1",
                   os.path.join(stage, "opt/demo/libbar.so"))
        changes: list[str] = []
        changed = adapt._fix_dangling_symlinks(
            stage, {"usr/lib/libbar.so.1"}, changes
        )
        self.assertTrue(changed)
        self.assertFalse(os.path.lexists(os.path.join(stage, "opt/demo/libbz2.so")))
        self.assertTrue(os.path.lexists(os.path.join(stage, "opt/demo/libbar.so")))
        self.assertTrue(any("libbz2.so" in c for c in changes))

    def test_loader_config_is_removed(self) -> None:
        deb = self._deb(
            "ldcfg.deb",
            files={
                "opt/demo/data.txt": b"x",
                "etc/ld.so.conf.d/vendor.conf": b"/opt/demo/lib\n",
            },
        )
        result = adapt.adapt_deb(
            deb, work=os.path.join(self.base, "work"), ledger=self.ledger,
        )
        self.assertEqual(result["blockers"], [])
        self.assertTrue(any("loader config" in item for item in result["fixes"]))
        self.assertFalse(os.path.exists(
            os.path.join(result["stage"], "etc/ld.so.conf.d/vendor.conf")
        ))

    def test_relocate_global_libs_only_dt_needed(self) -> None:
        stage = os.path.join(self.base, "stage")
        os.makedirs(os.path.join(stage, "opt/demo/bin"))
        os.makedirs(os.path.join(stage, "usr/lib"))
        _minimal_elf(
            os.path.join(stage, "opt/demo/bin/demo"),
            needed=["libfoo.so.1"],
        )
        with open(os.path.join(stage, "usr/lib/libfoo.so.1"), "wb") as handle:
            handle.write(b"x")
        with open(os.path.join(stage, "usr/lib/libping.so.1"), "wb") as handle:
            handle.write(b"x")
        report = {"private": {"global_dirs": [
            "usr/lib/libfoo.so.1", "usr/lib/libping.so.1",
        ]}}
        changes: list[str] = []
        blockers: list[str] = []
        changed = adapt._relocate_global_libs(
            stage, report, "demo", changes, blockers
        )
        self.assertTrue(changed)
        self.assertTrue(os.path.isfile(
            os.path.join(stage, "opt/demo/lib/libfoo.so.1")
        ))
        self.assertFalse(os.path.exists(
            os.path.join(stage, "usr/lib/libfoo.so.1")
        ))
        self.assertTrue(os.path.isfile(
            os.path.join(stage, "usr/lib/libping.so.1")
        ))
        self.assertTrue(any("libping.so.1" in item for item in blockers))

    def test_fix_runpaths_calls_patchelf_with_origin(self) -> None:
        stage = os.path.join(self.base, "stage")
        os.makedirs(os.path.join(stage, "opt/demo/bin"))
        os.makedirs(os.path.join(stage, "opt/demo/lib"))
        with open(os.path.join(stage, "opt/demo/bin/demo"), "wb") as handle:
            handle.write(b"x")
        with open(os.path.join(stage, "opt/demo/lib/libfoo.so.1"), "wb") as handle:
            handle.write(b"x")
        report = {"private": {"exposed": {"libfoo.so.1": ["opt/demo/bin/demo"]}}}
        changes: list[str] = []
        blockers: list[str] = []
        proc = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(adapt.shutil, "which", return_value="/usr/bin/patchelf"):
            with mock.patch.object(adapt.subprocess, "run", return_value=proc) as run:
                changed = adapt._fix_runpaths(stage, report, changes, blockers)
        self.assertTrue(changed)
        argv = run.call_args[0][0]
        self.assertEqual(argv[0], "/usr/bin/patchelf")
        self.assertIn("--set-rpath", argv)
        self.assertEqual(argv[argv.index("--set-rpath") + 1], "$ORIGIN/../lib")
        self.assertEqual(blockers, [])

    def test_fix_runpaths_preserves_existing_and_picks_closest_copy(self) -> None:
        stage = os.path.join(self.base, "stage")
        os.makedirs(os.path.join(stage, "opt/demo/bin"))
        os.makedirs(os.path.join(stage, "opt/demo/lib"))
        os.makedirs(os.path.join(stage, "opt/demo/other"))
        _minimal_elf(
            os.path.join(stage, "opt/demo/bin/demo"),
            needed=["libfoo.so.1", "libvlccore.so.9"],
            runpath="${ORIGIN}",
        )
        with open(os.path.join(stage, "opt/demo/bin/libfoo.so.1"), "wb") as h:
            h.write(b"x")
        with open(os.path.join(stage, "opt/demo/other/libfoo.so.1"), "wb") as h:
            h.write(b"x")
        with open(os.path.join(stage, "opt/demo/lib/libvlccore.so.9"), "wb") as h:
            h.write(b"x")
        report = {"private": {"exposed": {"libvlccore.so.9": ["opt/demo/bin/demo"]}}}
        proc = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(adapt.shutil, "which", return_value="/usr/bin/patchelf"):
            with mock.patch.object(adapt.subprocess, "run", return_value=proc) as run:
                adapt._fix_runpaths(stage, report, [], [])
        runpath = run.call_args[0][0][run.call_args[0][0].index("--set-rpath") + 1]
        self.assertIn("${ORIGIN}", runpath)
        self.assertIn("$ORIGIN/..", runpath)
        self.assertNotIn("other", runpath)

    def test_fix_runpaths_without_patchelf_is_blocker(self) -> None:
        report = {"private": {"exposed": {"libfoo.so.1": ["opt/demo/bin/demo"]}}}
        blockers: list[str] = []
        with mock.patch.object(adapt.shutil, "which", return_value=None):
            adapt._fix_runpaths(self.base, report, [], blockers)
        self.assertTrue(any("patchelf" in item for item in blockers))

    def test_externalize_libs_removes_chain(self) -> None:
        stage = os.path.join(self.base, "stage")
        os.makedirs(os.path.join(stage, "opt/demo/lib"))
        os.makedirs(os.path.join(stage, "opt/demo/keep"))
        _minimal_elf(
            os.path.join(stage, "opt/demo/lib/libfoo.so.1.2"),
            soname="libfoo.so.1",
        )
        os.symlink("libfoo.so.1.2", os.path.join(stage, "opt/demo/lib/libfoo.so.1"))
        os.symlink("libfoo.so.1", os.path.join(stage, "opt/demo/lib/libfoo.so"))
        with open(os.path.join(stage, "opt/demo/keep/libbar.so.1"), "wb") as h:
            h.write(b"x")
        changes: list[str] = []
        blockers: list[str] = []
        changed = adapt._externalize_libs(
            stage, {"libfoo.so.1": "ffmpeg"}, changes, blockers
        )
        self.assertTrue(changed)
        self.assertEqual(blockers, [])
        self.assertFalse(os.path.lexists(
            os.path.join(stage, "opt/demo/lib/libfoo.so.1.2")))
        self.assertFalse(os.path.lexists(
            os.path.join(stage, "opt/demo/lib/libfoo.so.1")))
        self.assertFalse(os.path.lexists(
            os.path.join(stage, "opt/demo/lib/libfoo.so")))
        self.assertTrue(os.path.isfile(
            os.path.join(stage, "opt/demo/keep/libbar.so.1")))
        self.assertTrue(any("libfoo.so.1 <- ffmpeg" in c for c in changes))

    def test_adapt_drop_files_and_script_overrides(self) -> None:
        deb = self._deb(
            "drop.deb",
            files={
                "opt/demo/data.txt": b"x",
                "opt/demo/extra.bin": b"y",
            },
            scripts={"postinst": b"#!/bin/sh\nwget http://example.invalid/x\n"},
        )
        overrides = os.path.join(self.base, "overrides")
        os.makedirs(overrides)
        with open(os.path.join(overrides, "postinst"), "w") as h:
            h.write("#!/bin/sh\necho ok\n")
        result = adapt.adapt_deb(
            deb,
            work=os.path.join(self.base, "work"),
            ledger=self.ledger,
            drop_files=["opt/demo/extra.bin"],
            script_overrides=overrides,
        )
        self.assertEqual(result["blockers"], [])
        stage = result["stage"]
        self.assertFalse(os.path.exists(os.path.join(stage, "opt/demo/extra.bin")))
        self.assertIn("usr/share/yuer/actions/demo/postinstall.sh",
                      result["shipped_scripts"])
        with open(os.path.join(stage, "usr/share/yuer/actions/demo/postinstall.sh")) as h:
            self.assertIn("echo ok", h.read())
        self.assertTrue(any("script override: postinst" in c for c in result["fixes"]))

    def test_cli_adapt_human_output(self) -> None:
        deb = self._deb("human.deb")
        work = os.path.join(self.base, "work")
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main([
                "adapt", deb, "--work", work, "--ledger", self.ledger,
            ])
        self.assertEqual(rc, 0)
        self.assertIn("adapt: stage ", out.getvalue())
        self.assertIn("verdict:", out.getvalue())

    def test_cli_adapt_json_and_pack(self) -> None:
        deb = self._deb("cli.deb")
        work = os.path.join(self.base, "work")
        out = os.path.join(self.base, "out")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main([
                "adapt", deb, "--work", work, "--ledger", self.ledger,
                "--json", "--pack", "--release", "1", "--class", "port",
                "--out", out,
            ])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["blockers"], [])
        self.assertTrue(payload["packed"].endswith(".chun"))
        self.assertTrue(os.path.isfile(payload["packed"]))


if __name__ == "__main__":
    unittest.main()
