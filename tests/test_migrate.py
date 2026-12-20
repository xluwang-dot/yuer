"""One-shot migration script: schema=1 (no magic) -> schema=2."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest

from yuer import install as installer
from yuer import pack as packer
from yuer.core import chunfile
from yuer.core import manifest as mf
from yuer.core.paths import Paths

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "scripts", "legacy", "migrate-schema2.py")


def _write_old_package(target: str, files: dict[str, bytes]) -> None:
    """Build an old package in schema=1 format (no magic)."""
    dirs = set()
    for path in files:
        parts = path.split("/")
        for i in range(1, len(parts)):
            dirs.add("/".join(parts[:i]))
    rows = [
        {"path": d, "kind": "dir", "mode": 0o755, "size": 0, "uid": 0, "gid": 0}
        for d in sorted(dirs)
    ]
    for path, data in sorted(files.items()):
        rows.append(
            {
                "path": path,
                "kind": "file",
                "mode": 0o755 if path.startswith("usr/bin/") else 0o644,
                "size": len(data),
                "uid": 0,
                "gid": 0,
                "sha256": "sha256:" + hashlib.sha256(data).hexdigest(),
            }
        )
    manifest = {
        "schema": 1,
        "name": "oldpkg",
        "version": "1.0",
        "release": 1,
        "arch": mf.arch_name(),
        "prefix": "/",
        "created_at": "2026-01-02T03:04:05Z",
        "packager": "yuer 0.1.0",
        "files_count": len(rows),
        "files_digest": mf.digest_rows(rows),
        "files": rows,
    }
    payload = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode()
    with tarfile.open(target, "w:xz", format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo("manifest.json")
        info.size = len(payload)
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(payload))
        data = tarfile.TarInfo("data")
        data.type = tarfile.DIRTYPE
        data.mode = 0o755
        archive.addfile(data)
        for d in sorted(dirs):
            entry = tarfile.TarInfo(f"data/{d}")
            entry.type = tarfile.DIRTYPE
            entry.mode = 0o755
            archive.addfile(entry)
        for path, content in files.items():
            info = tarfile.TarInfo(f"data/{path}")
            info.size = len(content)
            info.mode = 0o755 if path.startswith("usr/bin/") else 0o644
            archive.addfile(info, io.BytesIO(content))


class MigrateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.old = os.path.join(self.base, "oldpkg-1.0-1.x86_64.chun")
        _write_old_package(self.old, {"usr/bin/demo": b"#!/bin/sh\necho old\n"})
        self.out = os.path.join(self.base, "new")

    def _migrate(self, *extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, SCRIPT, self.old, "--class", "port",
             "-o", self.out, *extra],
            capture_output=True, text=True, check=False,
        )

    def test_produces_magic_and_schema2(self) -> None:
        result = self._migrate()
        self.assertEqual(result.returncode, 0, result.stderr)
        target = result.stdout.strip()
        self.assertTrue(os.path.isfile(target))
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(8), chunfile.MAGIC)
        with chunfile.open_archive(target) as archive:
            doc = json.loads(archive.extractfile("manifest.json").read())
        self.assertEqual(doc["schema"], 2)
        self.assertEqual(doc["class"], "port")
        self.assertEqual(doc["created_at"], "2026-01-02T03:04:05Z")
        self.assertIn("packaged_at", doc)
        self.assertEqual(doc["depends"], {"required": [], "optional": []})
        self.assertEqual(doc["provides"], [])
        self.assertEqual(doc["hooks"], {"postinstall": [], "preremove": []})
        self.assertEqual(doc["info_files"], [])

    def test_content_preserved_and_installable(self) -> None:
        result = self._migrate()
        self.assertEqual(result.returncode, 0, result.stderr)
        target = result.stdout.strip()
        old_doc = None
        with tarfile.open(self.old, "r:xz") as archive:
            old_doc = json.loads(archive.extractfile("manifest.json").read())
        with chunfile.open_archive(target) as archive:
            new_doc = json.loads(archive.extractfile("manifest.json").read())
        self.assertEqual(old_doc["files_digest"], new_doc["files_digest"])
        self.assertEqual(old_doc["files"], new_doc["files"])

        root = os.path.join(self.base, "root")
        os.makedirs(root)
        installer.install(Paths(root), target)
        with open(os.path.join(root, "usr/bin/demo"), "rb") as fh:
            self.assertEqual(fh.read(), b"#!/bin/sh\necho old\n")

    def test_cli_options_recorded(self) -> None:
        result = self._migrate(
            "--depends", "glibc>=2.44", "--optional-deps", "readline",
            "--hooks", "ldconfig", "--preremove", "install-info-remove",
            "--source-url", "https://example.invalid/x.tar.xz",
            "--source-sha256", "a" * 64,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        with chunfile.open_archive(result.stdout.strip()) as archive:
            doc = json.loads(archive.extractfile("manifest.json").read())
        self.assertEqual(doc["depends"]["required"], ["glibc>=2.44"])
        self.assertEqual(doc["depends"]["optional"], ["readline"])
        self.assertEqual(doc["hooks"]["postinstall"], ["ldconfig"])
        self.assertEqual(doc["hooks"]["preremove"], ["install-info-remove"])
        self.assertEqual(doc["source"]["sha256"], "sha256:" + "a" * 64)

    def test_already_schema2_rejected(self) -> None:
        stage = os.path.join(self.base, "stage")
        os.makedirs(os.path.join(stage, "usr/bin"))
        with open(os.path.join(stage, "usr/bin/new"), "wb") as fh:
            fh.write(b"x")
        fresh = packer.pack(stage, name="newpkg", version="2.0", class_="port",
                            out_dir=self.out)
        result = subprocess.run(
            [sys.executable, SCRIPT, fresh, "--class", "port", "-o", self.out],
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no migration needed", result.stderr)


if __name__ == "__main__":
    unittest.main()
