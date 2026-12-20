"""Configuration tests (t0009: metadata parsing removed)."""

from __future__ import annotations

import os
import tempfile
import unittest

from yuer import config
from yuer.core.jsonio import atomic_write_json
from yuer.core.paths import Paths


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.paths = Paths(self.root)

    # ---- defaults ----
    def test_defaults_are_root_relative(self) -> None:
        doc = config.defaults(self.paths)
        base = os.path.join(self.root, "sources", "yuer")
        self.assertEqual(doc["src_dir"], os.path.join(base, "src"))
        self.assertEqual(doc["build_dir"], os.path.join(base, "build"))

    def test_missing_file_falls_back_to_defaults(self) -> None:
        self.assertEqual(config.load(self.paths), config.defaults(self.paths))

    def test_user_config_overrides(self) -> None:
        target = config.config_path(self.paths)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        atomic_write_json(target, {"src_dir": "/tmp/other-src"}, mode=0o644)
        doc = config.load(self.paths)
        self.assertEqual(doc["src_dir"], "/tmp/other-src")
        self.assertEqual(doc["build_dir"], config.defaults(self.paths)["build_dir"])

    def test_broken_json_ignored(self) -> None:
        target = config.config_path(self.paths)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("{ bad json")
        self.assertEqual(config.load(self.paths), config.defaults(self.paths))

    # ---- work dirs ----
    def test_workdirs_created(self) -> None:
        dirs = config.workdirs(self.paths)
        self.assertTrue(os.path.isdir(dirs["src"]))
        self.assertTrue(os.path.isdir(dirs["build"]))

    def test_split_name_version(self) -> None:
        self.assertEqual(config.split_name_version("bison-3.8.2"), ("bison", "3.8.2"))
        self.assertEqual(config.split_name_version("util-linux-2.42.2"), ("util-linux", "2.42.2"))
        self.assertEqual(config.split_name_version("foo-1.0-rc1"), ("foo", "1.0-rc1"))
        self.assertEqual(config.split_name_version("gcc-16.2.0/"), ("gcc", "16.2.0"))
        with self.assertRaises(config.ConfigError):
            config.split_name_version("bison")

    def test_stage_root(self) -> None:
        os.environ.pop("YUER_STAGE", None)
        os.environ.pop("YUER_HOME", None)
        self.assertEqual(config.stage_root("/tmp/x"), "/tmp/x")
        os.environ["YUER_STAGE"] = "/tmp/stage"
        self.assertEqual(config.stage_root(), "/tmp/stage")
        os.environ.pop("YUER_STAGE")
        os.environ["YUER_HOME"] = "/tmp/home"
        self.assertEqual(config.stage_root(), "/tmp/home/stage")
        os.environ.pop("YUER_HOME")

    def test_package_dirs_layout(self) -> None:
        dirs = config.package_dirs(self.paths, "Lz4", "1.10.0")
        self.assertTrue(dirs["build"].endswith(os.path.join("build", "Lz4-1.10.0")))
        self.assertEqual(dirs["dest"], os.path.join(dirs["build"], "dest"))
        self.assertTrue(os.path.isdir(dirs["src"]))


if __name__ == "__main__":
    unittest.main()
