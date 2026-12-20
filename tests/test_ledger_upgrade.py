"""One-shot script upgrade-ledger-v2.py: ledger schema=1 -> 2 (old ledgers become incompatible)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

from yuer.core import store
from yuer.core.audit import Audit
from yuer.core.jsonio import atomic_write_json
from yuer.core.paths import Paths
from yuer.core.txn import new_txn_id

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "scripts", "legacy", "upgrade-ledger-v2.py")


def _v1_entry(name: str, version: str) -> dict:
    return {
        "name": name,
        "version": version,
        "release": 1,
        "arch": "x86_64",
        "prefix": "/",
        "class": "core",
        "installed_at": "2026-12-13T00:00:00Z",
        "packaged_at": "2026-12-13T00:00:00Z",
        "created_at": "2026-12-13T00:00:00Z",
        "txn": "20261213-000000-install-" + name,
        "description": f"{name} package",
        "depends": {"required": ["glibc>=2.44"], "optional": []},
        "hooks": {"postinstall": ["ldconfig"], "preremove": []},
        "files_count": 2,
        "files_digest": "sha256:" + "a" * 64,
        "manifest_digest": "sha256:" + "b" * 64,
        "files": [
            {"path": "usr", "kind": "dir", "mode": 493, "sha256": None,
             "link": None},
            {"path": "usr/bin/" + name, "kind": "file", "mode": 493,
             "sha256": "sha256:" + "c" * 64, "link": None, "suid": True},
        ],
    }


def write_v1(root: str) -> tuple[dict, Paths]:
    paths = Paths(root)
    for directory in paths.all_dirs():
        os.makedirs(directory, exist_ok=True)
    audit = Audit(paths)
    txn = new_txn_id(paths, "install", "fixture")
    committed = audit.append(txn, "install", phase="commit", reason="fixture")
    db = {
        "schema": 1,
        "updated_at": "2026-12-13T00:00:00Z",
        "audit_head": committed["hash"],
        "packages": {
            "zlib": _v1_entry("zlib", "1.3.2"),
            "demo": _v1_entry("demo", "1.0"),
        },
    }
    atomic_write_json(paths.pkgdb, db, mode=0o644)
    # existing text ledgers: the upgrade script must not touch them
    for label, directory in (("files", paths.files_dir),
                             ("manifest", paths.manifest_dir)):
        with open(os.path.join(directory, "zlib"), "w", encoding="utf-8") as fh:
            fh.write(f"# {label}\nusr/bin/zlib\n")
    return db, paths


class UpgradeScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name
        self.db, self.paths = write_v1(self.root)

    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, SCRIPT, "--root", self.root, *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def _load(self) -> dict:
        with open(self.paths.pkgdb, encoding="utf-8") as fh:
            return json.load(fh)

    def test_upgrade_v1_to_v2(self) -> None:
        before_text = {}
        for label, directory in (("files", self.paths.files_dir),
                                 ("manifest", self.paths.manifest_dir)):
            with open(os.path.join(directory, "zlib"), encoding="utf-8") as fh:
                before_text[label] = fh.read()

        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["upgraded"])
        self.assertEqual(report["schema_before"], 1)
        self.assertEqual(report["schema_after"], 2)
        self.assertEqual(report["packages"], 2)

        db = self._load()
        self.assertEqual(db["schema"], 2)
        self.assertEqual(sorted(db["packages"]), ["demo", "zlib"])
        entry = db["packages"]["zlib"]
        self.assertEqual(entry["name"], "zlib")
        for key in ("version", "release", "arch", "prefix", "installed_at",
                    "txn", "files_count", "files_digest", "manifest_digest"):
            self.assertEqual(entry[key], self.db["packages"]["zlib"][key])
        self.assertIsNone(entry["manifest"])
        for key in ("class", "depends", "hooks", "description",
                    "created_at", "packaged_at"):
            self.assertNotIn(key, entry)
        # files lines kept verbatim (including the suid declaration)
        self.assertEqual(entry["files"], self.db["packages"]["zlib"]["files"])
        self.assertTrue(entry["files"][1]["suid"])

        # text ledgers untouched
        for label, directory in (("files", self.paths.files_dir),
                                 ("manifest", self.paths.manifest_dir)):
            with open(os.path.join(directory, "zlib"),
                      encoding="utf-8") as fh:
                self.assertEqual(fh.read(), before_text[label])

        # audit chain intact, external anchor aligned, with upgrade begin/commit records
        self.assertEqual(Audit(self.paths).verify(db["audit_head"]), [])
        txn_file = os.path.join(self.paths.audit_dir, f"{report['txn']}.jsonl")
        with open(txn_file, encoding="utf-8") as fh:
            rows = [json.loads(line) for line in fh if line.strip()]
        self.assertEqual([row["phase"] for row in rows], ["begin", "commit"])
        self.assertTrue(all(row["op"] == "upgrade" for row in rows))
        ledger = rows[0]["ledger"]
        self.assertEqual(ledger["rule"], "ledger-v2")
        self.assertEqual(ledger["packages"], 2)
        self.assertIn("class", ledger["dropped_keys"])
        self.assertTrue(os.path.isfile(os.path.join(
            self.root, ledger["backup"]
        )))
        self.assertTrue(os.path.isfile(report["backup"]))

        # after the upgrade the new yuer reads it fine (v2)
        loaded = store.PkgDB(self.paths).load()
        self.assertEqual(loaded["schema"], 2)

    def test_rerun_is_idempotent(self) -> None:
        first = self._run()
        self.assertEqual(first.returncode, 0, first.stderr)
        with open(self.paths.pkgdb, "rb") as fh:
            snapshot = fh.read()
        second = self._run()
        self.assertEqual(second.returncode, 0, second.stderr)
        report = json.loads(second.stdout)
        self.assertFalse(report["upgraded"])
        self.assertEqual(report["packages"], 2)
        with open(self.paths.pkgdb, "rb") as fh:
            self.assertEqual(fh.read(), snapshot)

    def test_dry_run_writes_nothing(self) -> None:
        with open(self.paths.pkgdb, "rb") as fh:
            before = fh.read()
        audit_before = sorted(os.listdir(self.paths.audit_dir))
        result = self._run("--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["dry_run"])
        self.assertEqual(report["packages"], 2)
        with open(self.paths.pkgdb, "rb") as fh:
            self.assertEqual(fh.read(), before)
        self.assertEqual(sorted(os.listdir(self.paths.audit_dir)), audit_before)
        self.assertEqual(os.listdir(self.paths.backup_dir), [])

    def test_audit_chain_mismatch_refuses(self) -> None:
        db = self._load()
        db["audit_head"] = "sha256:" + "0" * 64
        atomic_write_json(self.paths.pkgdb, db, mode=0o644)
        with open(self.paths.pkgdb, "rb") as fh:
            before = fh.read()
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("audit chain", result.stderr)
        with open(self.paths.pkgdb, "rb") as fh:
            self.assertEqual(fh.read(), before)
        self.assertEqual(os.listdir(self.paths.backup_dir), [])

    def test_unknown_schema_refused(self) -> None:
        db = self._load()
        db["schema"] = 3
        atomic_write_json(self.paths.pkgdb, db, mode=0o644)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("schema", result.stderr)
        self.assertEqual(self._load()["schema"], 3)

    def test_missing_pkgdb_refused(self) -> None:
        os.unlink(self.paths.pkgdb)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ledger missing", result.stderr)

    def test_new_yuer_rejects_v1_ledger(self) -> None:
        with self.assertRaises(store.LedgerUpgradeRequired) as ctx:
            store.PkgDB(self.paths).load()
        self.assertIn("upgrade-ledger-v2.py", str(ctx.exception))

    def test_failure_after_begin_rolls_back_to_v1_and_reruns(self) -> None:
        """Disk write fails after the audit begin: ledger stays v1, external anchor aligned to abort, rerun succeeds."""
        import importlib.util
        from unittest import mock

        spec = importlib.util.spec_from_file_location(
            "upgrade_ledger_v2", SCRIPT
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # type: ignore[union-attr]
        with mock.patch("yuer.core.store.PkgDB.save",
                        side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                module.upgrade(self.root)
        db = self._load()
        self.assertEqual(db["schema"], 1)
        self.assertEqual(sorted(db["packages"]), ["demo", "zlib"])
        self.assertEqual(Audit(self.paths).verify(db["audit_head"]), [])
        result = module.upgrade(self.root)
        self.assertTrue(result["upgraded"])
        self.assertEqual(self._load()["schema"], 2)

    def test_cli_on_v1_ledger_reports_upgrade_script(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "yuer", "--root", self.root, "list"],
            capture_output=True, text=True, check=False, cwd=REPO,
        )
        self.assertEqual(result.returncode, 5)
        self.assertIn("upgrade-ledger-v2.py", result.stderr)


if __name__ == "__main__":
    unittest.main()
