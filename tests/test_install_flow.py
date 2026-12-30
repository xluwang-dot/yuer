"""install / remove / list loop (S3): D13 / D14 / conflicts / rollback."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from unittest import mock

from yuer import install as installer
from yuer.core.errors import ConflictError, InstallError, UsageError
from yuer.core.paths import Paths
from yuer import pack as packer


def make_stage(root: str, files: dict[str, bytes], links: dict[str, str] | None = None) -> str:
    stage = tempfile.mkdtemp(prefix="stage-", dir=root)
    for rel, data in files.items():
        full = os.path.join(stage, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(data)
        os.chmod(full, 0o755 if rel.startswith("usr/bin/") else 0o644)
    for rel, target in (links or {}).items():
        full = os.path.join(stage, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        os.symlink(target, full)
    return stage


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.root = os.path.join(self.base, "root")
        os.makedirs(self.root)
        self.paths = Paths(self.root)
        self.out = os.path.join(self.base, "out")
        self.stage = make_stage(
            self.base,
            {
                "usr/bin/demo": b"#!/bin/sh\necho demo\n",
                "usr/lib/libdemo.so.1.0": b"ELF",
                "usr/share/man/man1/demo.1": b".TH DEMO 1\n",
            },
            {"usr/lib/libdemo.so": "libdemo.so.1.0"},
        )

    def pack(self, name="demo", version="1.0", stage=None, extra=None, links=None,
             **kwargs) -> str:
        stage = stage or self.stage
        if extra or links:
            stage = make_stage(self.base, extra or {}, links or {})
        return packer.pack(
            stage, name=name, version=version, out_dir=self.out, class_="port",
            **kwargs,
        )

    def install(self, package, **kwargs):
        return installer.install(self.paths, package, **kwargs)


class InstallTests(Base):
    def test_install_list_remove(self) -> None:
        package = self.pack()
        result = self.install(package)
        self.assertEqual(result["name"], "demo")
        self.assertTrue(os.path.isfile(os.path.join(self.root, "usr/bin/demo")))
        self.assertTrue(os.path.islink(os.path.join(self.root, "usr/lib/libdemo.so")))
        self.assertEqual(os.readlink(os.path.join(self.root, "usr/lib/libdemo.so")), "libdemo.so.1.0")

        rows = installer.listing(self.paths)
        self.assertEqual([row["name"] for row in rows], ["demo"])
        self.assertGreater(rows[0]["files_count"], 0)

        installer.remove(self.paths, "demo")
        self.assertFalse(os.path.lexists(os.path.join(self.root, "usr/bin/demo")))
        self.assertEqual(installer.listing(self.paths), [])

    def test_install_and_remove_under_opt(self) -> None:
        """FHS /opt: package tree plus a cross-top-level relative symlink."""
        package = self.pack(
            extra={"opt/demo/bin/demo": b"#!/bin/sh\necho opt\n"},
            links={"usr/bin/demo": "../../opt/demo/bin/demo"},
        )
        result = self.install(package)
        self.assertEqual(result["name"], "demo")
        self.assertTrue(os.path.isfile(os.path.join(self.root, "opt/demo/bin/demo")))
        self.assertTrue(os.path.islink(os.path.join(self.root, "usr/bin/demo")))
        self.assertEqual(
            os.readlink(os.path.join(self.root, "usr/bin/demo")),
            "../../opt/demo/bin/demo",
        )
        installer.remove(self.paths, "demo")
        self.assertFalse(os.path.lexists(os.path.join(self.root, "opt/demo/bin/demo")))
        self.assertFalse(os.path.lexists(os.path.join(self.root, "usr/bin/demo")))

    def test_dry_run_writes_nothing(self) -> None:
        package = self.pack()
        result = self.install(package, dry_run=True)
        self.assertTrue(result["dry_run"])
        self.assertEqual(result["changes"], [])
        self.assertFalse(os.path.exists(os.path.join(self.root, "usr")))
        self.assertFalse(os.path.isfile(self.paths.pkgdb))

    def test_progress_enabled_writes_stderr_only(self) -> None:
        import io
        import sys
        import contextlib

        err = io.StringIO()
        out = io.StringIO()
        package = self.pack()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            result = self.install(package, progress=True)
        self.assertEqual(result["name"], "demo")
        self.assertIn("install: ", err.getvalue())
        self.assertEqual(out.getvalue(), "")

    def test_dry_run_reports_replace_path(self) -> None:
        target = os.path.join(self.root, "usr/bin/demo")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as fh:
            fh.write(b"old build")
        package = self.pack()
        result = self.install(package, dry_run=True)
        self.assertEqual(
            result["changes"],
            [{"action": "replace", "path": "usr/bin/demo", "reason": ""}],
        )
        self.assertEqual(result["actions"].get("replace"), 1)

    def test_reinstall_symlink_to_dir_is_noop(self) -> None:
        """A symlink pointing at a directory must stay noop on reinstall:
        os.path.isdir() follows links, so the old guard demoted it to replace."""
        stage = make_stage(
            self.base,
            {"usr/share/doc/target/README": b"x"},
            {"usr/share/doc/demo": "target"},
        )
        package = self.pack(stage=stage)
        self.install(package)
        result = self.install(package, dry_run=True)
        self.assertEqual(result["actions"].get("replace", 0), 0)
        self.assertEqual(result["changes"], [])

    def test_unowned_file_overwritten_and_recorded(self) -> None:
        target = os.path.join(self.root, "usr/bin/demo")
        os.makedirs(os.path.dirname(target))
        with open(target, "wb") as fh:
            fh.write(b"old ch7 build")
        package = self.pack()
        self.install(package)
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(), b"#!/bin/sh\necho demo\n")
        with open(os.path.join(self.paths.files_dir, "demo")) as fh:
            files_list = fh.read()
        self.assertIn("usr/bin/demo", files_list)

    def test_reinstall_identical_files_is_noop(self) -> None:
        package = self.pack()
        self.install(package)

        def backup_files() -> set[str]:
            found: set[str] = set()
            if os.path.isdir(self.paths.backup_dir):
                for dirpath, _, filenames in os.walk(self.paths.backup_dir):
                    for name in filenames:
                        found.add(os.path.join(dirpath, name))
            return found

        before = backup_files()
        result = self.install(package)
        self.assertEqual(result["actions"].get("replace", 0), 0)
        self.assertEqual(result["actions"].get("create", 0), 0)
        self.assertGreater(result["actions"].get("noop", 0), 0)
        self.assertEqual(backup_files(), before)

        with open(os.path.join(self.paths.files_dir, "demo")) as fh:
            self.assertIn("usr/bin/demo", fh.read())

        installer.remove(self.paths, "demo")
        self.assertFalse(os.path.lexists(os.path.join(self.root, "usr/bin/demo")))

    def test_reinstall_restores_mode_when_different(self) -> None:
        package = self.pack()
        self.install(package)
        target = os.path.join(self.root, "usr/bin/demo")
        os.chmod(target, 0o600)
        result = self.install(package)
        self.assertGreaterEqual(result["actions"].get("replace", 0), 1)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o755)

    def test_reinstall_replaces_changed_content(self) -> None:
        package = self.pack()
        self.install(package)
        target = os.path.join(self.root, "usr/bin/demo")
        with open(target, "wb") as fh:
            fh.write(b"local change\n")
        result = self.install(package)
        self.assertGreaterEqual(result["actions"].get("replace", 0), 1)
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(), b"#!/bin/sh\necho demo\n")

    def test_conflict_with_other_package(self) -> None:
        first = self.pack(name="one", version="1", extra={"usr/bin/tool": b"one"})
        self.install(first)
        second = self.pack(name="two", version="1", extra={"usr/bin/tool": b"two"})
        with self.assertRaises(ConflictError):
            self.install(second)

    def test_upgrade_removes_orphans(self) -> None:
        v1 = packer.pack(
            make_stage(self.base, {"usr/bin/a": b"a1", "usr/bin/b": b"b1"}),
            name="demo", version="1.0", out_dir=self.out, class_="port",
        )
        self.install(v1)
        b_path = os.path.join(self.root, "usr/bin/b")
        self.assertTrue(os.path.exists(b_path))
        v2 = packer.pack(
            make_stage(self.base, {"usr/bin/a": b"a2", "usr/bin/c": b"c2"}),
            name="demo", version="2.0", out_dir=self.out, class_="port",
        )
        self.install(v2)
        self.assertFalse(os.path.exists(b_path))
        self.assertTrue(os.path.exists(os.path.join(self.root, "usr/bin/c")))
        with open(os.path.join(self.root, "usr/bin/a"), "rb") as fh:
            self.assertEqual(fh.read(), b"a2")
        self.assertEqual(installer.listing(self.paths)[0]["version"], "2.0")

    def test_rollback_on_verify_failure(self) -> None:
        package = self.pack()
        fake = [
            mock.Mock(level="E", render=lambda: "E:V9 fake failure"),
        ]
        with mock.patch.object(installer, "verify_artifacts", return_value=fake):
            with self.assertRaises(Exception):
                self.install(package)
        self.assertFalse(os.path.lexists(os.path.join(self.root, "usr/bin/demo")))
        self.assertEqual(installer.listing(self.paths), [])

    def test_class_not_in_ledger_remove_needs_no_flag(self) -> None:
        """Ledger v2 stores no class: removal does not rely on core hard protection (the package preremove/instructions decide)."""
        import json

        package = packer.pack(
            make_stage(self.base, {"usr/lib/libz.so.1": b"z"}),
            name="zlib", version="1", out_dir=self.out, class_="core",
        )
        self.install(package)
        with open(self.paths.pkgdb, encoding="utf-8") as fh:
            entry = json.load(fh)["packages"]["zlib"]
        self.assertNotIn("class", entry)
        installer.remove(self.paths, "zlib")
        self.assertFalse(os.path.exists(os.path.join(self.root, "usr/lib/libz.so.1")))


class EtcTests(Base):
    def _package(self, data=b"new\n") -> str:
        return packer.pack(
            make_stage(self.base, {"etc/services": data, "usr/bin/demo": b"x"}),
            name="demo", version="1.0", out_dir=self.out, class_="port",
        )

    def _seed_etc(self) -> str:
        target = os.path.join(self.root, "etc/services")
        os.makedirs(os.path.dirname(target))
        with open(target, "wb") as fh:
            fh.write(b"old\n")
        return target

    def test_keep_default_without_ask(self) -> None:
        target = self._seed_etc()
        self.install(self._package())
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(), b"old\n")
        self.assertFalse(os.path.exists(target + ".old.1"))
        with open(os.path.join(self.paths.files_dir, "demo")) as fh:
            files_list = fh.read()
        self.assertNotIn("etc/services", files_list)

    def test_overwrite_creates_old_copy(self) -> None:
        target = self._seed_etc()
        self.install(self._package(), ask=lambda path, old, new: "overwrite")
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(), b"new\n")
        with open(target + ".old.1", "rb") as fh:
            self.assertEqual(fh.read(), b"old\n")
        with open(os.path.join(self.paths.files_dir, "demo")) as fh:
            files_list = fh.read()
        self.assertIn("etc/services", files_list)

    def test_abort_writes_nothing(self) -> None:
        target = self._seed_etc()
        with self.assertRaises(UsageError):
            self.install(self._package(), ask=lambda path, old, new: "abort")
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(), b"old\n")
        self.assertFalse(os.path.exists(os.path.join(self.root, "usr/bin/demo")))
        self.assertEqual(installer.listing(self.paths), [])

    def test_second_overwrite_uses_next_old_index(self) -> None:
        target = self._seed_etc()
        package = self._package(b"v1\n")
        self.install(package, ask=lambda path, old, new: "overwrite")
        package2 = packer.pack(
            make_stage(self.base, {"etc/services": b"v2\n"}),
            name="demo", version="2.0", out_dir=self.out, class_="port",
        )
        self.install(package2, ask=lambda path, old, new: "overwrite")
        with open(target + ".old.2", "rb") as fh:
            self.assertEqual(fh.read(), b"v1\n")

    def test_remove_keeps_etc(self) -> None:
        package = packer.pack(
            make_stage(self.base, {"etc/services": b"data\n"}),
            name="demo", version="1.0", out_dir=self.out, class_="port",
        )
        self.install(package)
        installer.remove(self.paths, "demo")
        self.assertTrue(os.path.exists(os.path.join(self.root, "etc/services")))


class ForgedPackageTests(Base):
    def test_legacy_suffix_rejected(self) -> None:
        package = self.pack()
        legacy = os.path.splitext(package)[0] + ".yuerpkg"
        os.rename(package, legacy)
        with self.assertRaises(InstallError) as ctx:
            self.install(legacy)
        self.assertIn(".chun", str(ctx.exception))

    def test_manifest_with_identity_file_rejected(self) -> None:
        import json
        import tarfile

        fake_manifest = {
            "schema": 1, "name": "evil", "version": "1", "release": 1,
            "arch": "x86_64", "prefix": "/", "files_count": 0,
            "files_digest": "sha256:" + "0" * 64, "files": [],
        }
        target = os.path.join(self.out if os.path.isdir(self.out) else self.base, "evil.chun")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with tarfile.open(target, "w:xz") as archive:
            payload = json.dumps(fake_manifest).encode()
            info = tarfile.TarInfo("manifest.json")
            info.size = len(payload)
            import io

            archive.addfile(info, io.BytesIO(payload))
        with self.assertRaises(InstallError):
            self.install(target)


class CliTests(Base):
    def test_non_tty_installs_by_default(self) -> None:
        """0.3.0: --yes is the default (non-interactive, /etc conflicts keep)."""
        import contextlib
        import io
        import sys
        from unittest import mock

        from yuer import cli

        package = self.pack()
        # force a non-tty so results do not differ when tests run inside an interactive terminal
        with mock.patch.object(sys, "stdin", io.StringIO("")):
            with contextlib.redirect_stdout(io.StringIO()):
                with contextlib.redirect_stderr(io.StringIO()):
                    rc = cli.main(["--root", self.root, "install", package])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(os.path.join(self.root, "usr/bin/demo")))

    def test_implicit_pack_from_stage(self) -> None:
        import contextlib
        import io

        from yuer import cli

        stage_root = os.path.join(self.base, "stageroot")
        pkgdir = os.path.join(stage_root, "util-linux-2.42.2")
        os.makedirs(os.path.join(pkgdir, "usr/bin"))
        with open(os.path.join(pkgdir, "usr/bin/lsblk"), "wb") as fh:
            fh.write(b"x")
        out = os.path.join(self.base, "out2")
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc = cli.main([
                "--root", self.base,
                "--stage", stage_root,
                "--out", out,
                "--class", "port",
                "util-linux-2.42.2",
            ])
        self.assertEqual(rc, 0)
        produced = buf.getvalue().strip()
        self.assertTrue(produced.endswith(".chun"))
        # default release is the auto YYMMDDNN (t0014): today's date + 01
        self.assertIn(
            f"util-linux-2.42.2-{cli._today_ymd()}01.",
            os.path.basename(produced),
        )

    def test_pack_missing_dir_reports_stage(self) -> None:
        import contextlib
        import io

        from yuer import cli

        with contextlib.redirect_stderr(io.StringIO()) as err:
            rc = cli.main(["--stage", os.path.join(self.base, "none"), "nope-1.0"])
        self.assertEqual(rc, 2)
        self.assertIn("staging root", err.getvalue())

    def test_json_list(self) -> None:
        import contextlib
        import io

        from yuer import cli

        package = self.pack()
        self.install(package)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["--root", self.root, "list", "--json"]), 0)


class ExtractSetuidTest(unittest.TestCase):
    """t0003: extraction must preserve setuid/setgid, otherwise 4755 cannot be restored on landing."""

    def test_extract_keeps_setuid_bit(self) -> None:
        import io
        import tarfile as _tarfile

        from yuer.install import _extract

        buf = io.BytesIO()
        with _tarfile.open(fileobj=buf, mode="w") as tf:
            info = _tarfile.TarInfo("data/usr/sbin/unix_chkpwd")
            payload = b"#!/bin/sh\n"
            info.size = len(payload)
            info.mode = 0o4755
            tf.addfile(info, io.BytesIO(payload))
        buf.seek(0)

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with _tarfile.open(fileobj=buf, mode="r") as tf:
            _extract(tf, tmp.name)

        full = os.path.join(tmp.name, "usr/sbin/unix_chkpwd")
        self.assertEqual(stat.S_IMODE(os.stat(full).st_mode), 0o4755)

    def test_extract_keeps_sgid_bit(self) -> None:
        import io
        import tarfile as _tarfile

        from yuer.install import _extract

        buf = io.BytesIO()
        with _tarfile.open(fileobj=buf, mode="w") as tf:
            info = _tarfile.TarInfo("data/usr/bin/wall")
            payload = b"#!/bin/sh\n"
            info.size = len(payload)
            info.mode = 0o2755
            tf.addfile(info, io.BytesIO(payload))
        buf.seek(0)

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with _tarfile.open(fileobj=buf, mode="r") as tf:
            _extract(tf, tmp.name)

        full = os.path.join(tmp.name, "usr/bin/wall")
        self.assertEqual(stat.S_IMODE(os.stat(full).st_mode), 0o2755)


class LedgerSuidTest(unittest.TestCase):
    """t0003: the ledger on disk must keep the suid declaration."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.root = os.path.join(self.base, "root")
        os.makedirs(self.root)
        self.paths = Paths(self.root)
        self.out = os.path.join(self.base, "out")

    def test_ledger_records_suid_declaration(self) -> None:
        import json

        stage = make_stage(self.base, {"usr/bin/sudemo": b"#!/bin/sh\n"})
        os.chmod(os.path.join(stage, "usr/bin/sudemo"), 0o4755)
        package = packer.pack(stage, name="demo", version="1.0", out_dir=self.out, class_="port")
        installer.install(self.paths, package)

        with open(self.paths.pkgdb, encoding="utf-8") as fh:
            db = json.load(fh)
        rows = [
            r for r in db["packages"]["demo"]["files"]
            if r["path"] == "usr/bin/sudemo"
        ]
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0].get("suid"), "pkgdb should record the suid declaration")


class DependsTests(Base):
    """t0004 section 2: missing required -> E; missing optional -> W."""

    def _pkg(self, name: str, version: str, files: dict[str, bytes], **kwargs) -> str:
        stage = make_stage(self.base, files)
        return packer.pack(
            stage, name=name, version=version, out_dir=self.out,
            class_="port", **kwargs,
        )

    def test_required_missing_rejected(self) -> None:
        package = self._pkg(
            "demo", "1.0", {"usr/bin/demo": b"x"},
            depends_required=["glibc>=2.44"],
        )
        with self.assertRaises(InstallError) as ctx:
            self.install(package)
        self.assertIn("required dependencies", str(ctx.exception))
        self.assertIn("glibc", str(ctx.exception))
        self.assertEqual(installer.listing(self.paths), [])

    def test_required_satisfied(self) -> None:
        self.install(self._pkg("glibc", "2.44", {"usr/lib/libc.so": b"c"}))
        package = self._pkg(
            "demo", "1.0", {"usr/bin/demo": b"x"},
            depends_required=["glibc>=2.44"],
        )
        result = self.install(package)
        self.assertEqual(result["name"], "demo")

    def test_required_version_mismatch_rejected(self) -> None:
        self.install(self._pkg("glibc", "2.39", {"usr/lib/libc.so": b"c"}))
        package = self._pkg(
            "demo", "1.0", {"usr/bin/demo": b"x"},
            depends_required=["glibc>=2.44"],
        )
        with self.assertRaises(InstallError) as ctx:
            self.install(package)
        self.assertIn("version mismatch", str(ctx.exception))

    def test_optional_missing_is_warning(self) -> None:
        package = self._pkg(
            "demo", "1.0", {"usr/bin/demo": b"x"},
            depends_optional=["readline"],
        )
        result = self.install(package)
        self.assertTrue(any("optional dependency" in w for w in result["warnings"]))
        self.assertTrue(os.path.isfile(os.path.join(self.root, "usr/bin/demo")))

    def test_optional_satisfied_no_warning(self) -> None:
        self.install(self._pkg("readline", "8.2", {"usr/lib/libreadline.so": b"r"}))
        package = self._pkg(
            "demo", "1.0", {"usr/bin/demo": b"x"},
            depends_optional=["readline>=8.0"],
        )
        result = self.install(package)
        self.assertFalse(any("optional dependency" in w for w in result["warnings"]))

    def test_required_case_insensitive(self) -> None:
        """Ledger keys keep the canonical LFS spelling (Linux-PAM), but
        pack-deps normalizes declared dependencies to lowercase (linux-pam).
        Matching must ignore case."""
        self.install(self._pkg("Linux-PAM", "1.7.2", {"usr/lib/libpam.so": b"p"}))
        package = self._pkg(
            "demo", "1.0", {"usr/bin/demo": b"x"},
            depends_required=["linux-pam>=1.7"],
        )
        result = self.install(package)
        self.assertEqual(result["name"], "demo")

    def test_optional_case_insensitive(self) -> None:
        self.install(self._pkg("Linux-PAM", "1.7.2", {"usr/lib/libpam.so": b"p"}))
        package = self._pkg(
            "demo", "1.0", {"usr/bin/demo": b"x"},
            depends_optional=["linux-pam>=1.7"],
        )
        result = self.install(package)
        self.assertFalse(any("optional dependency" in w for w in result["warnings"]))


class PackageFormatTests(Base):
    """schema=2 header and manifest validation (t0004 S1)."""

    def test_legacy_package_without_magic_rejected(self) -> None:
        """Old tar.xz (no magic) must be rejected."""
        import tarfile

        legacy = os.path.join(self.out, "legacy-1.0-1.x86_64.chun")
        os.makedirs(self.out, exist_ok=True)
        with tarfile.open(legacy, "w:xz") as archive:
            payload = b'{"schema": 1}'
            info = tarfile.TarInfo("manifest.json")
            info.size = len(payload)
            import io

            archive.addfile(info, io.BytesIO(payload))
        with self.assertRaises(InstallError) as ctx:
            self.install(legacy)
        self.assertIn("header", str(ctx.exception))

    def test_schema_1_inside_magic_package_rejected(self) -> None:
        """A manifest with magic but schema=1 is still rejected (blanket rule, no compatibility reader)."""
        doc = {
            "schema": 1, "name": "demo", "version": "1.0", "release": 1,
            "arch": "x86_64", "prefix": "/", "created_at": "2026-01-01T00:00:00Z",
            "packager": "yuer", "files_count": 0,
            "files_digest": "sha256:" + "0" * 64, "files": [],
        }
        import io
        import json

        from yuer.core import chunfile

        target = os.path.join(self.out, "oldstyle-1.0-1.x86_64.chun")
        os.makedirs(self.out, exist_ok=True)
        payload = json.dumps(doc).encode()
        with chunfile.create_archive(target) as archive:
            info = tarfile_ti("manifest.json", len(payload))
            archive.addfile(info, io.BytesIO(payload))
        with self.assertRaises(InstallError) as ctx:
            self.install(target)
        self.assertIn("schema", str(ctx.exception))

    def test_mode_tamper_rejected(self) -> None:
        """Flip a tar member's permission bits (content unchanged) -> manifest validation E."""
        import io

        from yuer.core import chunfile

        package = self.pack()
        tampered = package + ".tampered"
        with chunfile.open_archive(package) as archive:
            items = []
            for info in archive.getmembers():
                data = archive.extractfile(info).read() if info.isfile() else None
                items.append((info, data))
        with chunfile.create_archive(tampered) as archive:
            for info, data in items:
                if info.name == "data/usr/bin/demo":
                    info.mode = 0o644  # was 0755
                if data is not None:
                    archive.addfile(info, io.BytesIO(data))
                else:
                    archive.addfile(info)
        with self.assertRaises(InstallError) as ctx:
            self.install(tampered)
        self.assertIn("mode differs from manifest", str(ctx.exception))

    def test_entry_records_facts_and_manifest_archive(self) -> None:
        import json

        self.install(self.pack(description="demo desc"))
        with open(self.paths.pkgdb, encoding="utf-8") as fh:
            db = json.load(fh)
            entry = db["packages"]["demo"]
        self.assertEqual(db["schema"], 2)
        self.assertRegex(
            entry["installed_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"
        )
        for key in ("class", "depends", "hooks", "description",
                    "packaged_at", "created_at"):
            self.assertNotIn(key, entry)
        archive = os.path.join(self.paths.manifests_dir, "demo.json")
        self.assertTrue(os.path.isfile(archive))
        with open(archive, encoding="utf-8") as fh:
            archived = json.load(fh)
        self.assertEqual(archived["description"], "demo desc")
        self.assertEqual(entry["manifest"], installer.sha256_file(archive))
        rows = installer.listing(self.paths)
        self.assertEqual(rows[0]["description"], "demo desc")


class ExtInstallTests(Base):
    """Install-side behavior of chun's single extension point ext.json."""

    def _stage_with_ext(self, raw: bytes) -> str:
        stage = make_stage(self.base, {"usr/bin/demo": b"#!/bin/sh\necho demo\n"})
        with open(os.path.join(stage, "ext.json"), "wb") as fh:
            fh.write(raw)
        return stage

    def test_install_with_ext_not_installed_into_tree(self) -> None:
        import json

        raw = json.dumps(
            {"ext_schema": 1,
             "namespaces": {"chunos": {"class": "core"}, "alien": {"k": 1}}}
        ).encode()
        package = packer.pack(
            self._stage_with_ext(raw), name="demo", version="1.0",
            out_dir=self.out, class_="port",
        )
        result = self.install(package)
        self.assertEqual(result["name"], "demo")
        self.assertTrue(os.path.isfile(os.path.join(self.root, "usr/bin/demo")))
        self.assertFalse(os.path.lexists(os.path.join(self.root, "ext.json")))
        with open(self.paths.pkgdb, encoding="utf-8") as fh:
            entry = json.load(fh)["packages"]["demo"]
        self.assertNotIn("ext.json", {row["path"] for row in entry["files"]})
        with open(os.path.join(self.paths.files_dir, "demo"),
                  encoding="utf-8") as fh:
            self.assertNotIn("ext.json", fh.read())

    def test_load_package_returns_ext(self) -> None:
        raw = b'{"ext_schema": 1, "namespaces": {"chunos": {"class": "core"}}}'
        package = packer.pack(
            self._stage_with_ext(raw), name="demo", version="1.0",
            out_dir=self.out, class_="port",
        )
        doc, members, stage, ext_doc, manifest_raw = installer.load_package(package)
        self.addCleanup(self._cleanup, stage)
        self.assertEqual(doc["name"], "demo")
        self.assertTrue(members)
        self.assertEqual(ext_doc["namespaces"]["chunos"], {"class": "core"})
        self.assertEqual(json.loads(manifest_raw)["name"], "demo")

    def test_load_package_without_ext_is_empty(self) -> None:
        package = self.pack()
        _doc, _members, stage, ext_doc, _raw = installer.load_package(package)
        self.addCleanup(self._cleanup, stage)
        self.assertEqual(ext_doc, {"ext_schema": 1, "namespaces": {}})

    def test_future_ext_schema_ignored(self) -> None:
        raw = b'{"ext_schema": 2, "namespaces": {"future": [1]}}'
        package = packer.pack(
            self._stage_with_ext(raw), name="demo", version="1.0",
            out_dir=self.out, class_="port",
        )
        _doc, _members, stage, ext_doc, _raw = installer.load_package(package)
        self.addCleanup(self._cleanup, stage)
        self.assertEqual(ext_doc, {"ext_schema": 1, "namespaces": {}})

    def _rewrite_ext(self, package: str, raw: bytes | None, *,
                     symlink: bool = False) -> str:
        import io
        import tarfile

        from yuer.core import chunfile

        target = package + ".rewritten"
        with chunfile.open_archive(package) as archive:
            items = []
            for info in archive.getmembers():
                data = (
                    archive.extractfile(info).read()
                    if info.isfile() else None
                )
                items.append((info, data))
        with chunfile.create_archive(target) as archive:
            for info, data in items:
                if data is not None:
                    archive.addfile(info, io.BytesIO(data))
                else:
                    archive.addfile(info)
            if symlink:
                info = tarfile.TarInfo("ext.json")
                info.type = tarfile.SYMTYPE
                info.linkname = "manifest.json"
                archive.addfile(info)
            elif raw is not None:
                info = tarfile.TarInfo("ext.json")
                info.size = len(raw)
                info.mode = 0o644
                archive.addfile(info, io.BytesIO(raw))
        return target

    def test_bad_ext_in_package_rejected(self) -> None:
        package = self.pack()
        for raw in (b"not json", b"[]", b'{"ext_schema": 0}'):
            with self.subTest(raw=raw):
                bad = self._rewrite_ext(package, raw)
                with self.assertRaises(InstallError):
                    self.install(bad)

    def test_ext_symlink_rejected(self) -> None:
        package = self.pack()
        bad = self._rewrite_ext(package, None, symlink=True)
        with self.assertRaises(InstallError):
            self.install(bad)

    @staticmethod
    def _cleanup(stage: str) -> None:
        import shutil

        shutil.rmtree(stage, ignore_errors=True)


def tarfile_ti(name: str, size: int):
    import tarfile

    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = 0o644
    return info


if __name__ == "__main__":
    unittest.main()
