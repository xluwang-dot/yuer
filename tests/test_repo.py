"""Repository client tests (0.3.0): index cache, planning, downloads, CLI."""

from __future__ import annotations

import contextlib
import hashlib
import http.server
import io
import json
import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock

from yuer import cli, config, pack as packer
from yuer import install as installer
from yuer import repo as repolib
from yuer.core import chunfile
from yuer.core.errors import InstallError, RepoError
from yuer.core.paths import Paths


def make_stage(base: str, files: dict[str, bytes]) -> str:
    stage = tempfile.mkdtemp(prefix="stage-", dir=base)
    for rel, data in files.items():
        full = os.path.join(stage, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as handle:
            handle.write(data)
        os.chmod(full, 0o644)
    return stage


def read_ledger(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)["packages"]


def manifest_of(path: str) -> dict:
    with chunfile.open_archive(path) as archive:
        member = archive.getmember("manifest.json")
        return json.loads(archive.extractfile(member).read().decode("utf-8"))


class RepoBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.root = os.path.join(self.base, "root")
        os.makedirs(self.root)
        self.paths = Paths(self.root)
        self.out = os.path.join(self.base, "out")
        self.repo_dir = os.path.join(self.base, "repo")
        os.makedirs(os.path.join(self.repo_dir, "pkgs", "current"))
        self.set_repo("file://" + self.repo_dir)

    def set_repo(self, url: str) -> None:
        config.save(self.paths, {"repo": url})

    def pack_local(
        self,
        name: str,
        version: str,
        files: dict[str, bytes],
        depends: list[str] | None = None,
        **kwargs,
    ) -> str:
        stage = make_stage(self.base, files)
        return packer.pack(
            stage,
            name=name,
            version=version,
            out_dir=self.out,
            class_="port",
            depends_required=depends or [],
            depends_optional=[],
            **kwargs,
        )

    def publish(
        self,
        name: str,
        version: str,
        files: dict[str, bytes] | None = None,
        depends: list[str] | None = None,
        release: int = 1,
        **kwargs,
    ) -> str:
        package = self.pack_local(
            name,
            version,
            files or {f"usr/bin/{name}": f"#!/bin/sh\necho {name} {version}\n".encode()},
            depends,
            **kwargs,
        )
        current = os.path.join(self.repo_dir, "pkgs", "current")
        deprecated = os.path.join(self.repo_dir, "pkgs", "deprecated")
        for existing in sorted(os.listdir(current)):
            if not existing.endswith(".chun"):
                continue
            doc = manifest_of(os.path.join(current, existing))
            if doc.get("name") == name:
                os.makedirs(deprecated, exist_ok=True)
                shutil.move(os.path.join(current, existing), os.path.join(deprecated, existing))
        shutil.copy2(package, os.path.join(current, os.path.basename(package)))
        self.write_index()
        return os.path.join(current, os.path.basename(package))

    def write_index(self) -> None:
        current = os.path.join(self.repo_dir, "pkgs", "current")
        packages: dict[str, list[dict]] = {}
        for filename in sorted(os.listdir(current)):
            if not filename.endswith(".chun"):
                continue
            path = os.path.join(current, filename)
            doc = manifest_of(path)
            with open(path, "rb") as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
            entry = {
                "name": doc["name"],
                "version": doc["version"],
                "release": doc.get("release", 1),
                "arch": doc["arch"],
                "class": doc.get("class", "port"),
                "file": f"pkgs/current/{filename}",
                "sha256": "sha256:" + digest,
                "size": os.path.getsize(path),
                "files_count": doc.get("files_count", 0),
                "depends": doc.get("depends") or {"required": [], "optional": []},
                "provides": doc.get("provides") or [],
                "conflicts": doc.get("conflicts") or [],
                "replaces": doc.get("replaces") or [],
            }
            packages.setdefault(doc["name"], []).append(entry)
        index = {
            "repo_schema": 1,
            "generated_at": "2026-12-25T00:00:00Z",
            "packages": packages,
        }
        with open(os.path.join(self.repo_dir, "index.json"), "w", encoding="utf-8") as handle:
            json.dump(index, handle)

    def install_local(self, package: str) -> dict:
        return installer.install(self.paths, package)


class IndexCacheTests(RepoBase):
    def test_fetch_and_load_index(self) -> None:
        self.publish("demo", "1.0")
        result = repolib.fetch_index(self.paths)
        self.assertTrue(result["updated"])
        self.assertEqual(result["packages"], 1)
        self.assertTrue(os.path.isfile(self.paths.server_index))
        self.assertTrue(os.path.isfile(self.paths.server_meta))
        doc = repolib.load_cached_index(self.paths)
        self.assertEqual(doc["repo_schema"], 1)
        self.assertEqual(doc["packages"]["demo"][0]["version"], "1.0")

    def test_load_requires_update_first(self) -> None:
        with self.assertRaises(RepoError) as caught:
            repolib.load_cached_index(self.paths)
        self.assertIn('run "yuer update" first', str(caught.exception))

    def test_load_rejects_changed_repo_url(self) -> None:
        self.publish("demo", "1.0")
        repolib.fetch_index(self.paths)
        self.set_repo("file://" + self.repo_dir + "/../other")
        with self.assertRaises(RepoError) as caught:
            repolib.load_cached_index(self.paths)
        self.assertIn('run "yuer update" first', str(caught.exception))

    def test_load_rejects_tampered_index(self) -> None:
        self.publish("demo", "1.0")
        repolib.fetch_index(self.paths)
        with open(self.paths.server_index, "ab") as handle:
            handle.write(b" ")
        with self.assertRaises(RepoError) as caught:
            repolib.load_cached_index(self.paths)
        self.assertIn("checksum mismatch", str(caught.exception))

    def test_fetch_rejects_invalid_index_and_keeps_cache(self) -> None:
        self.publish("demo", "1.0")
        repolib.fetch_index(self.paths)
        with open(os.path.join(self.repo_dir, "index.json"), "w", encoding="utf-8") as handle:
            handle.write('{"repo_schema": 99, "packages": {}}')
        with self.assertRaises(RepoError):
            repolib.fetch_index(self.paths)
        # The old cache still loads.
        self.assertEqual(repolib.load_cached_index(self.paths)["repo_schema"], 1)

    def test_fetch_rejects_path_traversal_entry(self) -> None:
        self.publish("demo", "1.0")
        index_path = os.path.join(self.repo_dir, "index.json")
        with open(index_path, encoding="utf-8") as handle:
            doc = json.load(handle)
        doc["packages"]["demo"][0]["file"] = "../evil.chun"
        with open(index_path, "w", encoding="utf-8") as handle:
            json.dump(doc, handle)
        with self.assertRaises(RepoError):
            repolib.fetch_index(self.paths)

    def test_no_repo_configured(self) -> None:
        config.save(self.paths, {})
        with self.assertRaises(RepoError) as caught:
            repolib.fetch_index(self.paths)
        self.assertIn("no repository configured", str(caught.exception))


class PlanTests(RepoBase):
    def test_install_plan_closes_dependencies_in_order(self) -> None:
        self.publish("libdemo", "1.0")
        self.publish("demo", "1.0", depends=["libdemo>=1.0"])
        repolib.fetch_index(self.paths)
        plan = repolib.build_plan(self.paths, names=["demo"])
        names = [row["name"] for row in plan["plan"]]
        self.assertEqual(names, ["libdemo", "demo"])
        self.assertIsNone(plan["plan"][0]["from"])
        self.assertEqual(plan["plan"][1]["to"], "1.0")

    def test_installed_dependency_is_not_planned_again(self) -> None:
        lib_path = self.publish("libdemo", "1.0")
        self.publish("demo", "1.0", depends=["libdemo>=1.0"])
        repolib.fetch_index(self.paths)
        self.install_local(lib_path)
        plan = repolib.build_plan(self.paths, names=["demo"])
        self.assertEqual([row["name"] for row in plan["plan"]], ["demo"])

    def test_unknown_package_rejected(self) -> None:
        self.publish("demo", "1.0")
        repolib.fetch_index(self.paths)
        with self.assertRaises(RepoError) as caught:
            repolib.build_plan(self.paths, names=["nope"])
        self.assertIn("unknown package: nope", str(caught.exception))

    def test_update_plan_picks_newest_and_skips_unknown(self) -> None:
        package = self.publish("libdemo", "1.0")
        repolib.fetch_index(self.paths)
        self.install_local(package)
        plan = repolib.build_plan(self.paths, names=None)
        self.assertEqual(plan["plan"], [])

        self.publish("libdemo", "2.0")
        repolib.fetch_index(self.paths)
        plan = repolib.build_plan(self.paths, names=None)
        self.assertEqual(
            [(row["name"], row["from"], row["to"]) for row in plan["plan"]],
            [("libdemo", "1.0", "2.0")],
        )

        # A ledger entry that is not present in the repository is skipped.
        other = self.pack_local("zzz", "1.0", {"usr/bin/zzz": b"z"})
        self.install_local(other)
        plan = repolib.build_plan(self.paths, names=None)
        self.assertIn(
            {"name": "zzz", "reason": "not in repository"}, plan["skipped"]
        )

    def test_local_version_newer_is_skipped(self) -> None:
        self.publish("libdemo", "1.0")
        repolib.fetch_index(self.paths)
        newer = self.pack_local("libdemo", "5.0", {"usr/bin/libdemo": b"new"})
        self.install_local(newer)
        plan = repolib.build_plan(self.paths, names=None)
        self.assertEqual(plan["plan"], [])
        self.assertIn(
            {"name": "libdemo", "reason": "local version newer than repository"},
            plan["skipped"],
        )

    def test_dependency_constraint_conflict(self) -> None:
        self.publish("libdemo", "1.0")
        self.publish("libdemo", "2.0")
        self.publish("demo", "1.0", depends=["libdemo>=2.0"])
        self.publish("old", "1.0", depends=["libdemo<2.0"])
        repolib.fetch_index(self.paths)
        with self.assertRaises(InstallError):
            repolib.build_plan(self.paths, names=["demo", "old"])

    def test_missing_dependency_is_rejected(self) -> None:
        self.publish("demo", "1.0", depends=["ghost>=1.0"])
        repolib.fetch_index(self.paths)
        with self.assertRaises(InstallError) as caught:
            repolib.build_plan(self.paths, names=["demo"])
        self.assertIn("ghost>=1.0", str(caught.exception))

    def test_dependency_cycle_is_rejected(self) -> None:
        self.publish("a", "1.0", depends=["b>=1.0"])
        self.publish("b", "1.0", depends=["a>=1.0"])
        repolib.fetch_index(self.paths)
        with self.assertRaises(RepoError) as caught:
            repolib.build_plan(self.paths, names=["a"])
        self.assertIn("dependency cycle", str(caught.exception))

    def test_dependency_upgrade_when_installed_version_unsatisfied(self) -> None:
        old_lib = self.publish("libdemo", "1.0")
        stash = os.path.join(self.base, "old-libdemo.chun")
        shutil.copy2(old_lib, stash)
        self.publish("libdemo", "2.0")
        self.publish("demo", "1.0", depends=["libdemo>=2.0"])
        repolib.fetch_index(self.paths)
        self.install_local(stash)
        plan = repolib.build_plan(self.paths, names=["demo"])
        self.assertEqual(
            [(row["name"], row["from"], row["to"]) for row in plan["plan"]],
            [("libdemo", "1.0", "2.0"), ("demo", None, "1.0")],
        )


class DownloadTests(RepoBase):
    def test_download_plan_returns_verified_files(self) -> None:
        self.publish("demo", "1.0")
        repolib.fetch_index(self.paths)
        plan = repolib.build_plan(self.paths, names=["demo"])
        dest = tempfile.mkdtemp(prefix="dl-", dir=self.base)
        files = repolib.download_plan(plan["plan"], plan["repo"], dest, progress=False)
        self.assertEqual(len(files), 1)
        self.assertTrue(os.path.isfile(files[0]))
        self.assertEqual(
            files[0], os.path.join(dest, "demo-1.0-1.x86_64.chun")
        )

    def test_download_checksum_mismatch_rejected(self) -> None:
        self.publish("demo", "1.0")
        repolib.fetch_index(self.paths)
        plan = repolib.build_plan(self.paths, names=["demo"])
        # Corrupt the repository file after the index was generated.
        current = os.path.join(self.repo_dir, "pkgs", "current")
        name = os.listdir(current)[0]
        with open(os.path.join(current, name), "wb") as handle:
            handle.write(b"corrupted")
        dest = tempfile.mkdtemp(prefix="dl-", dir=self.base)
        with mock.patch("yuer.repo.time.sleep"):
            with self.assertRaises(RepoError) as caught:
                repolib.download_plan(plan["plan"], plan["repo"], dest)
        self.assertIn("download failed", str(caught.exception))


class SearchTests(RepoBase):
    def test_search_local_matches_filenames(self) -> None:
        package = self.publish(
            "demo",
            "1.0",
            files={"usr/bin/demo": b"d", "usr/lib/libdemo.so.1": b"l"},
        )
        self.install_local(package)
        matches = repolib.search_local(self.paths, "LIBDEMO")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["name"], "demo")
        self.assertEqual(matches[0]["paths"], ["usr/lib/libdemo.so.1"])
        self.assertEqual(repolib.search_local(self.paths, "nothing"), [])

    def test_search_remote_uses_http_api(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if not self.path.startswith("/api/v1/search?path="):
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(
                    {
                        "schema": 1,
                        "matches": [
                            {
                                "name": "glibc",
                                "version": "2.44",
                                "release": 1,
                                "arch": "x86_64",
                                "file": "pkgs/current/glibc-2.44-1.x86_64.chun",
                                "paths": ["lib/libc.so.6"],
                            }
                        ],
                        "truncated": False,
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (httpd.shutdown(), httpd.server_close()))
        port = httpd.server_address[1]
        self.set_repo(f"http://127.0.0.1:{port}")
        result = repolib.search_remote(self.paths, "libc")
        self.assertEqual(result["matches"][0]["name"], "glibc")
        self.assertFalse(result["truncated"])

    def test_search_remote_file_repo_is_unavailable(self) -> None:
        with self.assertRaises(RepoError):
            repolib.search_remote(self.paths, "libc")


class CliRepoTests(RepoBase):
    def _cli(self, *argv: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["--root", self.root, *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_update_then_install_then_upgrade(self) -> None:
        self.publish("libdemo", "1.0")
        self.publish("demo", "1.0", depends=["libdemo>=1.0"])
        rc, out, err = self._cli("update", "--json")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertTrue(payload["index_updated"])
        self.assertEqual(payload["plan"], [])

        rc, out, err = self._cli("install", "demo", "--json")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual([row["name"] for row in payload["plan"]], ["libdemo", "demo"])
        self.assertEqual(payload["installed"], 2)
        self.assertEqual(payload["updated"], 0)
        ledger = read_ledger(self.paths.pkgdb)
        self.assertEqual(sorted(ledger), ["demo", "libdemo"])
        self.assertTrue(os.path.isfile(os.path.join(self.root, "usr/bin/demo")))

        rc, out, err = self._cli("install", "demo", "--json")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["plan"], [])

        self.publish("libdemo", "1.1")
        self.publish("demo", "1.1", depends=["libdemo>=1.0"])
        rc, out, err = self._cli("update", "--dry-run", "--json")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertTrue(payload["dry_run"])
        self.assertEqual(
            [(row["name"], row["from"], row["to"]) for row in payload["plan"]],
            [("libdemo", "1.0", "1.1"), ("demo", "1.0", "1.1")],
        )
        ledger = read_ledger(self.paths.pkgdb)
        self.assertEqual(ledger["demo"]["version"], "1.0")

        rc, out, err = self._cli("update", "--json")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["updated"], 2)
        ledger = read_ledger(self.paths.pkgdb)
        self.assertEqual(ledger["demo"]["version"], "1.1")
        self.assertEqual(ledger["libdemo"]["version"], "1.1")

    def test_repo_install_preinstall_check_blocks_all(self) -> None:
        self.publish(
            "libdemo", "1.0", hooks_preinstall=["user-exists:libdemo"]
        )
        self.publish(
            "demo",
            "1.0",
            files={"usr/bin/demo": b"#!/bin/sh\necho demo\n"},
            depends=["libdemo>=1.0"],
        )
        self.assertEqual(self._cli("update")[0], 0)
        rc, out, err = self._cli("install", "demo")
        self.assertEqual(rc, 4)
        self.assertIn("action required", err)
        self.assertIn("user-exists:libdemo", err)
        # Nothing was installed, not even the package without failing checks.
        self.assertFalse(os.path.isfile(self.paths.pkgdb))
        self.assertEqual(out, "")

    def test_install_requires_index_after_config_change(self) -> None:
        self.publish("demo", "1.0")
        rc, _, err = self._cli("install", "demo")
        self.assertEqual(rc, 1)
        self.assertIn('run "yuer update" first', err)

    def test_update_without_repo_config_errors(self) -> None:
        config.save(self.paths, {})
        rc, _, err = self._cli("update")
        self.assertEqual(rc, 1)
        self.assertIn("no repository configured", err)

    def test_remove_warns_about_reverse_dependency(self) -> None:
        self.publish("libdemo", "1.0")
        self.publish("demo", "1.0", depends=["libdemo>=1.0"])
        self.assertEqual(self._cli("update")[0], 0)
        self.assertEqual(self._cli("install", "demo")[0], 0)
        rc, out, err = self._cli("remove", "libdemo")
        self.assertEqual(rc, 0, err)
        self.assertIn("demo", out)
        self.assertIn("warning", out)
        ledger = read_ledger(self.paths.pkgdb)
        self.assertNotIn("libdemo", ledger)

    def test_list_name_shows_repository_availability(self) -> None:
        self.publish("libdemo", "1.0")
        self.publish("demo", "1.0", depends=["libdemo>=1.0"])
        self.assertEqual(self._cli("update")[0], 0)
        self.assertEqual(self._cli("install", "libdemo")[0], 0)
        rc, out, err = self._cli("list", "libdemo", "--json")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual([row["name"] for row in payload["installed"]], ["libdemo"])
        self.assertEqual([row["name"] for row in payload["available"]], ["libdemo"])

    def test_list_name_without_index_does_not_fail(self) -> None:
        # Repository configured but never updated: list still works (local only + hint).
        rc, out, err = self._cli("list", "demo")
        self.assertEqual(rc, 0, err)
        self.assertIn("available", out)
        self.assertIn("yuer update", out)

    def test_search_cli_local_only(self) -> None:
        package = self.publish(
            "demo", "1.0", files={"usr/bin/demo": b"d", "usr/lib/libdemo.so.1": b"l"}
        )
        self.install_local(package)
        config.save(self.paths, {})  # no repository -> local search only
        rc, out, err = self._cli("search", "libdemo", "--json")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["local"][0]["name"], "demo")
        self.assertIsNone(payload["remote"])


if __name__ == "__main__":
    unittest.main()
