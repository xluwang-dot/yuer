"""``pack`` — staging tree -> .chun (lossless tar.xz)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from yuer import cli
from yuer.core import manifest as mf
from yuer.pack import PackError, auto_release, pack, releases_in_out


from contextlib import contextmanager

from yuer.core import chunfile


@contextmanager
def opened(target: str):
    """Open the tar after validating the magic (same read path as install)."""
    with chunfile.open_archive(target) as archive:
        yield archive


class PackTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.stage = os.path.join(self.base, "stage")
        os.makedirs(os.path.join(self.stage, "usr/bin"))
        self.bin = os.path.join(self.stage, "usr/bin/demo")
        with open(self.bin, "wb") as fh:
            fh.write(b"#!/bin/sh\necho demo\n")
        os.chmod(self.bin, 0o755)
        os.symlink("demo", os.path.join(self.stage, "usr/bin/demo-link"))

    def _pack(self, **kwargs) -> str:
        params = dict(name="demo", version="1.0", class_="port", out_dir=os.path.join(self.base, "out"))
        params.update(kwargs)
        return pack(self.stage, **params)

    def test_filename_and_layout(self) -> None:
        target = self._pack()
        self.assertTrue(target.endswith(f"demo-1.0-1.{mf.arch_name()}.chun"))
        with opened(target) as archive:
            names = archive.getnames()
        self.assertIn("manifest.json", names)
        self.assertIn("data", names)
        self.assertIn("data/usr/bin/demo", names)
        self.assertIn("data/usr/bin/demo-link", names)

    def test_symlink_and_mode_preserved(self) -> None:
        target = self._pack()
        with opened(target) as archive:
            link = archive.getmember("data/usr/bin/demo-link")
            self.assertTrue(link.issym())
            self.assertEqual(link.linkname, "demo")
            exe = archive.getmember("data/usr/bin/demo")
            self.assertTrue(exe.isfile())
            self.assertEqual(exe.mode, 0o755)
            self.assertEqual((exe.uid, exe.gid), (0, 0))
            self.assertEqual((exe.uname, exe.gname), ("root", "root"))

    def test_manifest_inside_archive_is_valid(self) -> None:
        target = self._pack(description="demo pkg")
        with opened(target) as archive:
            handle = archive.extractfile("manifest.json")
            self.assertIsNotNone(handle)
            import json

            doc = json.loads(handle.read())
        self.assertEqual(mf.validate(doc), [])
        self.assertEqual(doc["description"], "demo pkg")
        self.assertEqual(doc["files_count"], 4)

    def test_magic_header(self) -> None:
        """The 8-byte magic prefixes the package (before the xz stream); no magic is rejected."""
        target = self._pack()
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(8), mf.MAGIC)
        # the xz stream is not at the head -> system tar cannot unpack it directly (the reader must validate the magic first)
        result = subprocess.run(
            ["tar", "-tJf", target], capture_output=True, text=True, check=False
        )
        self.assertNotEqual(result.returncode, 0)

    def test_manifest_schema_is_2(self) -> None:
        target = self._pack()
        with opened(target) as archive:
            doc = json.loads(archive.extractfile("manifest.json").read())
        self.assertEqual(doc["schema"], 2)
        self.assertEqual(doc["class"], "port")
        self.assertEqual(set(doc["depends"]), {"required", "optional"})
        self.assertEqual(set(doc["hooks"]), {"postinstall", "preremove"})
        self.assertEqual(doc["provides"], [])
        self.assertEqual(doc["conflicts"], [])
        self.assertEqual(doc["replaces"], [])
        self.assertTrue(doc["created_at"].endswith("Z"))
        self.assertTrue(doc["packaged_at"].endswith("Z"))

    def test_class_is_required(self) -> None:
        with self.assertRaises(PackError) as ctx:
            pack(self.stage, name="demo", version="1.0",
                 out_dir=os.path.join(self.base, "out"))
        self.assertIn("class", str(ctx.exception))

    def test_depends_and_hooks_recorded(self) -> None:
        target = self._pack(
            depends_required=["glibc>=2.44", "libnl"],
            depends_optional=["readline"],
            hooks_postinstall=["ldconfig", "install-info"],
            hooks_preremove=["install-info-remove"],
        )
        with opened(target) as archive:
            doc = json.loads(archive.extractfile("manifest.json").read())
        self.assertEqual(doc["depends"]["required"], ["glibc>=2.44", "libnl"])
        self.assertEqual(doc["depends"]["optional"], ["readline"])
        self.assertEqual(doc["hooks"]["postinstall"], ["ldconfig", "install-info"])
        self.assertEqual(doc["hooks"]["preremove"], ["install-info-remove"])

    def test_unknown_hook_action_rejected(self) -> None:
        with self.assertRaises(PackError) as ctx:
            self._pack(hooks_postinstall=["rm -rf /"])
        self.assertIn("unknown action", str(ctx.exception))

    def test_self_dependency_rejected(self) -> None:
        with self.assertRaises(PackError) as ctx:
            self._pack(depends_required=["demo"])
        self.assertIn("self-reference", str(ctx.exception))

    def test_extract_roundtrip(self) -> None:
        target = self._pack()
        dest = os.path.join(self.base, "extract")
        os.makedirs(dest)
        with opened(target) as archive:
            try:
                archive.extractall(dest, filter="data")
            except TypeError:  # Python 3.11
                archive.extractall(dest)
        extracted = os.path.join(dest, "data/usr/bin/demo")
        with open(extracted, "rb") as fh:
            self.assertEqual(fh.read(), b"#!/bin/sh\necho demo\n")
        self.assertTrue(os.path.islink(os.path.join(dest, "data/usr/bin/demo-link")))
        self.assertEqual(os.stat(extracted).st_mode & 0o777, 0o755)

    def test_deterministic_with_source_date_epoch(self) -> None:
        os.environ["SOURCE_DATE_EPOCH"] = "0"
        self.addCleanup(os.environ.pop, "SOURCE_DATE_EPOCH", None)
        first = self._pack(out_dir=os.path.join(self.base, "a"))
        second = self._pack(out_dir=os.path.join(self.base, "b"))
        with open(first, "rb") as fh:
            digest_a = hashlib.sha256(fh.read()).hexdigest()
        with open(second, "rb") as fh:
            digest_b = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(digest_a, digest_b)

    def test_info_dir_excluded_but_flags_has_info(self) -> None:
        """`usr/share/info/dir` never enters the manifest, but its presence must be recorded as has_info.

        dir is a generated index shared by packages (under DESTDIR each package makes its own local snapshot),
        the correct semantics is appending it on the real machine via the postinstall hook `install-info` after install.
        """
        info = os.path.join(self.stage, "usr/share/info")
        os.makedirs(info)
        with open(os.path.join(info, "dir"), "w", encoding="utf-8") as fh:
            fh.write("* Menu:\n* demo: (demo).  Demo.\n")
        for name in ("demo.info", "demo.info-1"):
            with open(os.path.join(info, name), "w", encoding="utf-8") as fh:
                fh.write("INFO\n")

        target = self._pack(out_dir=os.path.join(self.base, "info-out"))
        with opened(target) as archive:
            doc = json.loads(archive.extractfile("manifest.json").read())
            names = archive.getnames()

        self.assertNotIn("data/usr/share/info/dir", names, "dir must not enter the package")
        paths = {row["path"] for row in doc["files"]}
        self.assertNotIn("usr/share/info/dir", paths, "dir must not enter the ledger")
        self.assertNotIn("has_info", doc, "has_info is folded into info_files")
        # only primary info files count; split volumes like .info-1 do not
        self.assertEqual(doc.get("info_files"), ["usr/share/info/demo.info"])
        # the .info and its split volumes in the same directory still enter the package
        self.assertIn("usr/share/info/demo.info", paths)
        self.assertIn("usr/share/info/demo.info-1", paths)

    def test_bytecode_cache_excluded(self) -> None:
        """``__pycache__`` and ``*.pyc`` are runtime-derived and excluded at pack.

        the .pyc headers written by a DESTDIR install record the build directory `.py` mtime,
        the installed .py keeps the source tarball mtime; the mismatch makes the interpreter rewrite
        the pyc in place on first import, drifting its content away from the digest taken at pack time. Bytecode can be
        regenerated from the .py and must not be content worth verifying.
        """
        pkgdir = os.path.join(self.stage, "usr/lib/python3.14")
        cache = os.path.join(pkgdir, "__pycache__")
        os.makedirs(cache)
        with open(os.path.join(pkgdir, "demo.py"), "w", encoding="utf-8") as fh:
            fh.write("VALUE = 1\n")
        with open(os.path.join(pkgdir, "demo.pyc"), "w", encoding="utf-8") as fh:
            fh.write("legacy-bytecode\n")
        with open(os.path.join(cache, "demo.cpython-314.pyc"), "wb") as fh:
            fh.write(b"\x00bytecode\x00")

        target = self._pack(out_dir=os.path.join(self.base, "pyc-out"))
        with opened(target) as archive:
            doc = json.loads(archive.extractfile("manifest.json").read())
            names = archive.getnames()

        paths = {row["path"] for row in doc["files"]}
        self.assertIn("usr/lib/python3.14/demo.py", paths, "source file must enter the package")
        self.assertNotIn("usr/lib/python3.14/__pycache__", paths, "cache dir must not enter the ledger")
        self.assertNotIn("usr/lib/python3.14/__pycache__/demo.cpython-314.pyc", paths)
        self.assertNotIn("usr/lib/python3.14/demo.pyc", paths, ".pyc in the same dir must not enter the ledger either")
        self.assertFalse(
            [n for n in names if n.endswith(".pyc") or "__pycache__" in n],
            "no bytecode cache may appear in the archive",
        )

    def test_no_info_dir_means_no_flag(self) -> None:
        target = self._pack(out_dir=os.path.join(self.base, "no-info-out"))
        with opened(target) as archive:
            doc = json.loads(archive.extractfile("manifest.json").read())
        self.assertNotIn("has_info", doc)
        self.assertEqual(doc.get("info_files"), [])

    def test_setuid_recorded_in_manifest(self) -> None:
        """t0003: setuid is not stripped; the manifest records the suid declaration for install to restore."""
        su = os.path.join(self.stage, "usr/bin/su")
        with open(su, "wb") as fh:
            fh.write(b"#!/bin/sh\n")
        os.chmod(su, 0o4755)

        target = self._pack(out_dir=os.path.join(self.base, "suid-out"))
        with opened(target) as archive:
            doc = json.loads(archive.extractfile("manifest.json").read())
            info = archive.getmember("data/usr/bin/su")
        row = {r["path"]: r for r in doc["files"]}["usr/bin/su"]
        self.assertTrue(row.get("suid"), "manifest should record suid")
        self.assertEqual(row["mode"], 0o4755, "permission bits must be preserved intact")
        self.assertTrue(info.mode & 0o4000, "tar member must carry the setuid bit")

    def test_plain_file_not_marked_suid(self) -> None:
        target = self._pack(out_dir=os.path.join(self.base, "nosuid-out"))
        with opened(target) as archive:
            doc = json.loads(archive.extractfile("manifest.json").read())
        for row in doc["files"]:
            self.assertNotIn("suid", row)
            self.assertNotIn("sgid", row)

    def test_reject_bad_tree(self) -> None:
        os.makedirs(os.path.join(self.stage, "usr/lib64"))
        with open(os.path.join(self.stage, "usr/lib64/libx.so"), "w") as fh:
            fh.write("x")
        with self.assertRaises(PackError) as ctx:
            self._pack()
        self.assertIn("usr/lib64", str(ctx.exception))

    def test_reject_identity_file(self) -> None:
        os.makedirs(os.path.join(self.stage, "etc"))
        with open(os.path.join(self.stage, "etc/passwd"), "w") as fh:
            fh.write("root:x:0:0::/root:/bin/bash\n")
        with self.assertRaises(PackError) as ctx:
            self._pack()
        self.assertIn("identity file", str(ctx.exception))

    def test_reject_empty(self) -> None:
        empty = os.path.join(self.base, "empty")
        os.makedirs(empty)
        with self.assertRaises(PackError):
            pack(empty, name="x", version="1", class_="port", out_dir=self.base)


@unittest.skipUnless(
    shutil.which("gcc") and shutil.which("strip") and shutil.which("objcopy"),
    "requires gcc + binutils to verify pre-pack strip",
)
class PackStripIntegrationTest(unittest.TestCase):
    """pack strips by default: ELF shrinks, .dbg enters the manifest, .la disappears."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.stage = os.path.join(self.base, "stage")
        os.makedirs(os.path.join(self.stage, "usr/bin"))
        os.makedirs(os.path.join(self.stage, "usr/lib"))
        csrc = os.path.join(self.base, "prog.c")
        with open(csrc, "w", encoding="utf-8") as fh:
            fh.write("int main(void){return 0;}\n")
        self.prog = os.path.join(self.stage, "usr/bin/prog")
        subprocess.run(
            ["gcc", "-g", "-O0", "-o", self.prog, csrc],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.size_before = os.path.getsize(self.prog)
        with open(os.path.join(self.stage, "usr/lib/libdemo.la"), "w") as fh:
            fh.write("libdir='/usr/lib'\n")

    def test_pack_strips_without_dbg(self) -> None:
        out = os.path.join(self.base, "out")
        target = pack(self.stage, name="demo", version="1", class_="port", out_dir=out)
        self.assertLess(os.path.getsize(self.prog), self.size_before)
        self.assertFalse(os.path.exists(self.prog + ".dbg"))
        self.assertFalse(os.path.exists(os.path.join(self.stage, "usr/lib/libdemo.la")))
        with opened(target) as archive:
            names = archive.getnames()
            doc = json.loads(archive.extractfile("manifest.json").read())
        self.assertIn("data/usr/bin/prog", names)
        self.assertNotIn("data/usr/bin/prog.dbg", names)
        paths = {row["path"] for row in doc["files"]}
        self.assertNotIn("usr/bin/prog.dbg", paths)
        self.assertNotIn("usr/lib/libdemo.la", paths)

    def _payload(self, target: str) -> tuple[str, dict[str, bytes]]:
        """Return (files_digest, {member: bytes}), ignoring metadata other than manifest.json."""
        payload: dict[str, bytes] = {}
        with opened(target) as archive:
            doc = json.loads(archive.extractfile("manifest.json").read())
            for info in archive.getmembers():
                if not info.isfile() or info.name == "manifest.json":
                    continue
                payload[info.name] = (info.mtime, archive.extractfile(info).read())
        return doc["files_digest"], payload

    def test_repeated_pack_same_payload(self) -> None:
        """Packing the same tree twice must yield an identical payload (including mtimes).

        measured 2026-12-12: strip rewrote already-stripped files and refreshed mtimes while pack
        wrote mtimes into the tar, so two consecutive glibc packs had different sha256 and the ledger
        kept seeing replace. The fix is to leave the original untouched when strip content is unchanged (see yuer/strip.py).

        The whole-package sha256 still differs because of the manifest ``created_at`` (real time);
        set ``SOURCE_DATE_EPOCH`` for byte-level reproducibility (covered by another test).
        """
        out = os.path.join(self.base, "out3")
        first = pack(self.stage, name="demo", version="1", class_="port", out_dir=out)
        digest_a, payload_a = self._payload(first)
        second = pack(self.stage, name="demo", version="1", class_="port", out_dir=out)
        digest_b, payload_b = self._payload(second)

        self.assertEqual(digest_a, digest_b, "files_digest changed: the ledger would misjudge it as modified")
        self.assertEqual(payload_a, payload_b, "payload or mtime changed: tar bytes would drift")

    def test_no_strip(self) -> None:
        target = pack(self.stage, name="demo", version="1", class_="port",
                      out_dir=os.path.join(self.base, "out2"), strip=False)
        self.assertEqual(os.path.getsize(self.prog), self.size_before)
        self.assertFalse(os.path.exists(self.prog + ".dbg"))
        with opened(target) as archive:
            doc = json.loads(archive.extractfile("manifest.json").read())
        paths = {row["path"] for row in doc["files"]}
        self.assertIn("usr/lib/libdemo.la", paths)


class ExtMemberTests(unittest.TestCase):
    """``ext.json``: optional tar root-level member, never in data/ or the manifest."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.stage = os.path.join(self.base, "stage")
        os.makedirs(os.path.join(self.stage, "usr/bin"))
        prog = os.path.join(self.stage, "usr/bin/demo")
        with open(prog, "wb") as fh:
            fh.write(b"#!/bin/sh\necho demo\n")
        os.chmod(prog, 0o755)

    def _pack(self, out: str = "out", **kwargs) -> str:
        params = dict(name="demo", version="1.0", class_="port",
                      out_dir=os.path.join(self.base, out))
        params.update(kwargs)
        return pack(self.stage, **params)

    def test_no_ext_member_by_default(self) -> None:
        target = self._pack()
        with opened(target) as archive:
            self.assertNotIn("ext.json", archive.getnames())

    def test_ext_written_verbatim_and_not_in_manifest(self) -> None:
        raw = json.dumps(
            {"ext_schema": 1, "namespaces": {"chunos": {"class": "core"}}}
        ).encode()
        with open(os.path.join(self.stage, "ext.json"), "wb") as fh:
            fh.write(raw)
        target = self._pack()
        with opened(target) as archive:
            names = archive.getnames()
            self.assertIn("ext.json", names)
            self.assertNotIn("data/ext.json", names)
            self.assertEqual(archive.extractfile("ext.json").read(), raw)
            doc = json.loads(archive.extractfile("manifest.json").read())
        self.assertEqual(doc["files_count"], 3)  # usr, usr/bin, usr/bin/demo
        self.assertNotIn("ext.json", {row["path"] for row in doc["files"]})

    def test_ext_does_not_change_files_digest(self) -> None:
        plain = self._pack(out="plain")
        with open(os.path.join(self.stage, "ext.json"), "wb") as fh:
            fh.write(b'{"ext_schema": 1, "namespaces": {}}')
        extended = self._pack(out="extended")
        digests = []
        for target in (plain, extended):
            with opened(target) as archive:
                doc = json.loads(archive.extractfile("manifest.json").read())
            digests.append(doc["files_digest"])
        self.assertEqual(digests[0], digests[1])

    def test_future_ext_schema_kept_verbatim(self) -> None:
        raw = b'{"ext_schema": 2, "namespaces": {"future": [1, 2]}}'
        with open(os.path.join(self.stage, "ext.json"), "wb") as fh:
            fh.write(raw)
        target = self._pack()
        with opened(target) as archive:
            self.assertEqual(archive.extractfile("ext.json").read(), raw)

    def test_bad_ext_rejected(self) -> None:
        path = os.path.join(self.stage, "ext.json")
        for raw in (b"not json", b"[]", b'{"ext_schema": 0}',
                    b'{"ext_schema": 1, "namespaces": []}'):
            with self.subTest(raw=raw):
                with open(path, "wb") as fh:
                    fh.write(raw)
                with self.assertRaises(PackError):
                    self._pack()

    def test_ext_must_be_regular_file(self) -> None:
        path = os.path.join(self.stage, "ext.json")
        os.symlink("usr/bin/demo", path)
        with self.assertRaises(PackError):
            self._pack()
        os.unlink(path)
        os.mkdir(path)
        with self.assertRaises(PackError):
            self._pack()


class CliReleaseTest(unittest.TestCase):
    """``pack --release`` (t0010): YYMMDDNN release count from the CLI."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.stage_root = os.path.join(self.base, "stage")
        self.stage = os.path.join(self.stage_root, "demo-1.0")
        os.makedirs(os.path.join(self.stage, "usr/bin"))
        target = os.path.join(self.stage, "usr/bin/demo")
        with open(target, "wb") as fh:
            fh.write(b"#!/bin/sh\necho demo\n")
        os.chmod(target, 0o755)
        self.out = os.path.join(self.base, "out")
        os.makedirs(self.out)

    def _cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main([
                "--root", self.base,
                "--stage", self.stage_root,
                "--out", self.out,
                "--class", "port",
                *argv,
                "demo-1.0",
            ])
        return rc, out.getvalue(), err.getvalue()

    @staticmethod
    def _manifest(path: str) -> dict:
        with chunfile.open_archive(path) as archive:
            member = archive.getmember("manifest.json")
            return json.loads(archive.extractfile(member).read().decode("utf-8"))

    def test_release_flag_sets_filename_and_manifest(self) -> None:
        rc, out, err = self._cli("--release", "26122601")
        self.assertEqual(rc, 0, err)
        target = os.path.join(self.out, f"demo-1.0-26122601.{mf.arch_name()}.chun")
        self.assertTrue(os.path.isfile(target), out)
        self.assertEqual(self._manifest(target)["release"], 26122601)

    def test_default_release_is_auto_today01(self) -> None:
        rc, out, err = self._cli()
        self.assertEqual(rc, 0, err)
        ymd = cli._today_ymd()
        target = os.path.join(self.out, f"demo-1.0-{ymd}01.{mf.arch_name()}.chun")
        self.assertTrue(os.path.isfile(target), out)
        self.assertEqual(self._manifest(target)["release"], ymd * 100 + 1)
        self.assertIn("(auto)", err)

    def test_auto_release_increments_within_the_day(self) -> None:
        ymd = cli._today_ymd()
        # output dir already holds today's #5 -> next pack must be #6
        stale = os.path.join(self.out, f"demo-1.0-{ymd}05.{mf.arch_name()}.chun")
        with open(stale, "wb") as fh:
            fh.write(b"placeholder")
        rc, out, err = self._cli()
        self.assertEqual(rc, 0, err)
        target = os.path.join(self.out, f"demo-1.0-{ymd}06.{mf.arch_name()}.chun")
        self.assertTrue(os.path.isfile(target), out)
        self.assertEqual(self._manifest(target)["release"], ymd * 100 + 6)

    def test_auto_release_ignores_other_days(self) -> None:
        ymd = cli._today_ymd()
        # yesterday's numbers never extend today's counter
        stale = os.path.join(self.out, f"demo-1.0-{ymd - 1}09.{mf.arch_name()}.chun")
        with open(stale, "wb") as fh:
            fh.write(b"placeholder")
        rc, out, err = self._cli()
        self.assertEqual(rc, 0, err)
        target = os.path.join(self.out, f"demo-1.0-{ymd}01.{mf.arch_name()}.chun")
        self.assertTrue(os.path.isfile(target), out)
        self.assertEqual(self._manifest(target)["release"], ymd * 100 + 1)

    def test_release_must_be_positive(self) -> None:
        for bad in ("0", "-1"):
            with self.subTest(bad=bad):
                rc, _out, _err = self._cli("--release", bad)
                self.assertNotEqual(rc, 0)


class AutoReleaseHelperTest(unittest.TestCase):
    """t0014: auto release helpers (``pack.auto_release`` / ``releases_in_out``)."""

    def test_first_pack_of_the_day_is_01(self) -> None:
        self.assertEqual(auto_release("demo", "1.0", today=261227, used=[]), 26122701)

    def test_counts_only_today(self) -> None:
        used = [26122705, 26122609, 1, "26122707", None, "junk"]
        self.assertEqual(
            auto_release("demo", "1.0", today=261227, used=used), 26122708
        )

    def test_exhausted_counter_raises(self) -> None:
        with self.assertRaises(PackError):
            auto_release("demo", "1.0", today=261227, used=[26122799])

    def test_releases_in_out(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for entry in (
            "demo-1.0-26122601.x86_64.chun",
            "demo-1.0-26122703.x86_64.chun",
            "demo-1.0-26122709.aarch64.chun",
            "other-1.0-26122709.x86_64.chun",
            "demo-1.0.txt",
        ):
            with open(os.path.join(tmp.name, entry), "wb"):
                pass
        self.assertEqual(
            releases_in_out(tmp.name, "demo", "1.0"),
            [26122601, 26122703, 26122709],
        )
        self.assertEqual(
            releases_in_out(os.path.join(tmp.name, "missing"), "demo", "1.0"), []
        )


if __name__ == "__main__":
    unittest.main()
